%%%-------------------------------------------------------------------
%%% @doc gateway/config/vm.args.src against the scale suite's copy of it.
%%%
%%% The scale suite starts its gateway peer with yuzu_gw_prod_vm_args:args/0.
%%% This reads the shipped vm.args.src, drops comments, blank lines and the
%%% -name and -setcookie lines (those carry ${VAR} substitutions the suite does
%%% not use), splits the rest into tokens and compares them, as a multiset, with
%%% that list. A flag added to, removed from or changed in one and not the other
%%% fails here. The repository root is found as yuzu_gw_config_files_tests does.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_prod_vm_args_tests).

-include_lib("eunit/include/eunit.hrl").

vm_args_src_matches_the_scale_suite_flags_test() ->
    {ok, Root} = yuzu_gw_config_files_tests:repo_root(),
    {ok, Bin} = file:read_file(filename:join([Root, "gateway", "config", "vm.args.src"])),
    FromFile = file_tokens(binary_to_list(Bin)),
    ?assertEqual(lists:sort(FromFile), lists:sort(yuzu_gw_prod_vm_args:args())).

%% The tokens of every line that is neither a comment, blank, -name nor -setcookie.
file_tokens(Text) ->
    Lines = [string:trim(L) || L <- string:split(Text, "\n", all)],
    lists:append([string:tokens(L, " \t")
                  || L <- Lines, L =/= "", hd(L) =/= $#, not is_node_identity(L)]).

is_node_identity(Line) ->
    lists:prefix("-name", Line) orelse lists:prefix("-setcookie", Line).
