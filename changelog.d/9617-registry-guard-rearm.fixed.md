- **The Windows registry guard no longer goes blind for 30 seconds when a key's parents are deleted under it.** If a
  parent key was deleted in the moment between opening it and watching it, the guard held no watch until its 30 s
  retry, so a change made in that time was reported late. It now moves to the next existing parent at once (#9617).
