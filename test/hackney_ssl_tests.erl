%%%-------------------------------------------------------------------
%%% @author benoitc
%%% @copyright (C) 2018, <COMPANY>
%%% @doc
%%%
%%% @end
%%% Created : 02. Apr 2018 11:42
%%%-------------------------------------------------------------------
-module(hackney_ssl_tests).
-author("benoitc").

-include_lib("eunit/include/eunit.hrl").
-include("hackney_lib.hrl").
-include_lib("public_key/include/public_key.hrl").


setup() -> ok.

teardown(_) -> ok.

empty_clen_test_() ->
  {
    "test SSL",
    {
      setup,
      fun start/0, fun stop/1,
      {
        foreach,
        fun setup/0, fun teardown/1,
        [
          fun wildcard_cert/1,
          fun custom_ssl_opts_hostname_verification/1,
          fun googleapis_ssl_opts_test/1
        ]
      }
    }
  }.

%% The default options take their trust anchors from `cacertfile_path'. Point
%% it at the bundle in the test directory so that these requests do not depend
%% on the trust store of the machine running the tests, which on OTP 24 does
%% not exist as far as `public_key' is concerned.
start() ->
  error_logger:tty(false),
  ok = application:set_env(hackney, cacertfile_path, cacertfile()),
  {ok, _} = application:ensure_all_started(hackney),
  ok.

stop(_) ->
  application:stop(hackney),
  ok = application:unset_env(hackney, cacertfile_path),
  error_logger:tty(true),
  ok.

cacertfile() ->
  filename:join(filename:dirname(code:which(?MODULE)), "cacerts.pem").

%% A local TLS server presents a certificate for `*.wildcard.test'. The
%% client sends the hostname to check as SNI, so the test needs no DNS.
%% A wildcard matches exactly one label.
wildcard_cert(_) ->
    #{server_config := ServerOpts, client_config := ClientOpts} =
        public_key:pkix_test_data(
          #{server_chain =>
                #{root => key_opts(),
                  peer => key_opts() ++
                      [{extensions,
                            [#'Extension'{extnID = ?'id-ce-subjectAltName',
                                          extnValue = [{dNSName, "*.wildcard.test"}],
                                          critical = false}]}]},
            client_chain => #{root => key_opts(), peer => key_opts()}}),
    {ok, LSock} = ssl:listen(0, [{active, false}, {reuseaddr, true}, binary
                                 | ServerOpts]),
    {ok, {_, Port}} = ssl:sockname(LSock),
    Server = spawn_link(fun() -> accept_loop(LSock) end),
    ok = ssl:controlling_process(LSock, Server),
    URL = <<"https://localhost:", (integer_to_binary(Port))/binary, "/">>,
    CAFile = filename:join(filename:dirname(code:which(?MODULE)), "wildcard_ca.pem"),
    ok = file:write_file(CAFile, public_key:pem_encode(
                                   [{'Certificate', Der, not_encrypted}
                                    || Der <- proplists:get_value(cacerts, ClientOpts)])),
    Request =
        fun(Host) ->
                SSLOpts = [{cacertfile, CAFile},
                           {server_name_indication, Host}],
                case hackney:get(URL, [], <<>>, [{ssl_options, SSLOpts}]) of
                    {ok, 200, _, _} -> valid;
                    _ -> error
                end
        end,
    Results = [{Host, Request(Host)} || Host <- ["foo.wildcard.test",
                                                 "a.b.wildcard.test",
                                                 "wildcard.test",
                                                 "foo.other.test"]],
    unlink(Server),
    exit(Server, kill),
    ok = file:delete(CAFile),
    ?_assertEqual([{"foo.wildcard.test", valid},
                   {"a.b.wildcard.test", error},
                   {"wildcard.test", error},
                   {"foo.other.test", error}],
                  Results).

key_opts() ->
    [{key, {namedCurve, secp256r1}}, {digest, sha256}].

accept_loop(LSock) ->
    case ssl:transport_accept(LSock) of
        {ok, TSock} ->
            spawn(fun() -> serve(TSock) end),
            accept_loop(LSock);
        {error, _} ->
            ok
    end.

serve(TSock) ->
    case ssl:handshake(TSock, 5000) of
        {ok, Sock} ->
            _ = ssl:recv(Sock, 0, 5000),
            _ = ssl:send(Sock, <<"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n"
                                 "connection: close\r\n\r\n">>),
            ssl:close(Sock);
        {error, _} ->
            ok
    end.

custom_ssl_opts_hostname_verification(_) ->
    URL = <<"https://www.googleapis.com">>,
    %% Test with custom ssl_options that should not override hostname verification
    CustomSSLOpts = [{versions, ['tlsv1.2', 'tlsv1.3']}, {ciphers, []}],
    Opts = [{ssl_options, CustomSSLOpts}],
    Resp = case hackney:get(URL, [], <<>>, Opts) of
             {ok, _, _, _} -> valid;
             _ -> error
           end,
    ?_assertEqual(Resp, valid).

googleapis_ssl_opts_test(_) ->
    %% Erlang translation of the Elixir test that failed in 1.22.0
    URL = "https://www.googleapis.com/oauth2/v1/certs",
    SSLOpts = [
        {versions, ['tlsv1.2']},
        {verify, verify_peer},
        {cacertfile, cacertfile()},
        {depth, 10},
        {customize_hostname_check, [
            {match_fun, public_key:pkix_verify_hostname_match_fun(https)}
        ]}
    ],
    Opts = [
        {ssl_options, SSLOpts},
        {recv_timeout, 500},
        {with_body, true}
    ],
    Resp = case hackney:request(get, URL, [], "", Opts) of
             {ok, 200, _Headers, _Body} -> success;
             _ -> error
           end,
    ?_assertEqual(Resp, success).

