%%%-------------------------------------------------------------------
%%% @doc The production VM flags, as the scale suite starts its gateway peer.
%%%
%%% This is a hand-kept copy of gateway/config/vm.args.src less the node name
%%% and the cookie. yuzu_gw_prod_vm_args_tests reads the real file and fails
%%% when the two differ, so the scale suite's claim to run "with the production
%%% VM flags" stays true. Change a flag in vm.args.src, change it here in the
%%% same commit; the order below follows the file.
%%% @end
%%%-------------------------------------------------------------------
-module(yuzu_gw_prod_vm_args).

-export([args/0]).

-spec args() -> [string()].
args() ->
    ["+K", "true", "+A", "128", "+SDio", "128", "+P", "4194304", "+Q", "2097152",
     "+SDcpu", "0:0",
     "+MBas", "aobf", "+MBlmbcs", "512", "+MEas", "aobf",
     "+MHsbct", "8", "+Muacful", "de", "+Mumadtn", "true",
     "+sbwt", "none", "+sbwtdcpu", "none", "+sbwtdio", "none",
     "+K", "true",
     "-env", "ERL_FULLSWEEP_AFTER", "20", "+zdbbl", "32768"].
