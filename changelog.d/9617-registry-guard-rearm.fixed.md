- **The Windows registry guard no longer loses its watch when a parent key is deleted or recreated while the guard is
  setting that watch.** If the parent was deleted in that moment, the guard held no watch until its 30 s retry. If a
  lower parent came back, the guard watched one level too high and could miss the key's return. A change made in that
  time was reported late or not at all. The guard now looks again at once. If it still cannot set a watch, it looks
  again within 30 s; before, a longer backoff setting could delay that, and a guard that had just restored a key could
  skip it. A renamed key or parent key is still not detected until another change wakes the guard (#9617).
