- **Agent shutdown retries the Spark baseline flush (#5641).** A shutdown calls the Guardian
  stop more than once (usually two or three times). Only the first call used to try to save
  baseline captures that were still waiting, so a capture whose write failed because the local
  store was briefly locked was lost even when the lock cleared a moment later. Later calls now give
  another chance to save what is still waiting, under the same per-call write budgets and the same
  rule that skips a late flush on a slow store. A capture already saved and cleared is not tried
  again. The six shutdown summary messages about unsaved captures are logged once each; four now say
  the captures are still unpersisted, and the two skip messages say captures not already saved are
  lost. Per-write errors can still repeat. While captures are still waiting on a store that stays
  locked, each later call takes about one second longer (measured on a Linux debug build). No effect
  while Spark detection is off, which is the shipped configuration.
