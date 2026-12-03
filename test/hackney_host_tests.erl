-module(hackney_host_tests).
-include_lib("eunit/include/eunit.hrl").
-include("hackney.hrl").

%% The connection host is lowercased.
connection_host_test_() ->
    {setup,
     fun() -> {ok, Apps} = application:ensure_all_started(hackney), Apps end,
     fun(Apps) -> [application:stop(A) || A <- lists:reverse(Apps)] end,
     [?_assertEqual(Expected, connection_host(Host))
      || {Host, Expected} <- [{"Example.COM", "example.com"},
                              {"example.com", "example.com"},
                              {"XN--BCHER-KVA.Example", "xn--bcher-kva.example"},
                              {"127.0.0.1", "127.0.0.1"}]]}.

connection_host(Host) ->
    Client = #client{transport = hackney_tcp, host = Host, port = 80, options = []},
    {Connection, _} = hackney_connection:new(Client),
    hackney_connection:get_property(host, Connection).

%% Trailing dots are removed from the host before the hostname check.
check_hostname_test_() ->
    [?_assertEqual(Expected, check_hostname(Host))
     || {Host, Expected} <- [{"example.com", "example.com"},
                             {"example.com.", "example.com"},
                             {"example.com..", "example.com"},
                             {"a.b.c", "a.b.c"}]].

check_hostname(Host) ->
    Opts = hackney_ssl:check_hostname_opts(Host),
    {_Fun, UserState} = proplists:get_value(verify_fun, Opts),
    proplists:get_value(check_hostname, UserState).
