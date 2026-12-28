- **A renamed or swapped Registry key is re-watched at once by the Spark Registry mechanism
  (#10167).** On a watch whose target key exists, when the path check decides the key was renamed
  away, re-pointed or lost, the watch is re-established immediately, without waiting for the 30
  second retry delay: up to three times in a row per watch, then at most once per 30 seconds. The
  `registry watch hive unloaded` verdict, the `registry watch unverifiable` third strike, and a
  moved or re-pointed verdict on a watch whose target key does not exist wait for the retry; a
  check that runs after a user hive is already gone sees the path as lost and re-watches at once,
  and the ordinary unload route re-opens the path at once when the held handle fires. A key
  renamed away with nothing replacing it reports recovered, with no notification coverage, almost
  at once after the check that found it. Each at-once re-establishment opens and registers, so it
  writes audit events on an audited key like any other; record counts for a real move or a rename
  loop have not been measured. On one Windows box (author-run, 18 runs each, with the path check
  on at a 5 or 60 second interval), an in-process test harness, not a running agent daemon, drove
  the real Spark engine and Registry mechanism with the Guardian engine consuming them
  (`prefer_spark` on, on a scratch hive). The parent of the watched key was renamed away, a
  stand-in was created at the path, and the watched value in the real, renamed key was changed;
  one second later the stand-in was moved aside and that changed key was put back. That changed
  value was reported as drift about 5.2 seconds after the attack started, without waiting out the
  30 second retry delay. In the 60 second runs no periodic check had run, so the move was found by
  the event check on the ancestor chain; rename loops, audit record counts and behaviour under
  load were not measured. Not reachable in a shipped configuration: `prefer_spark` is off and the
  path check is off by default.
