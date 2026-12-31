section: Fixed
* `sort()` in a `ptc-js/v1` script now sorts the variable itself, as `push()` already changes it. Before, `items.sort(...)` on its own line had no effect.
* A script that changes a nested value, for example `groups[key].push(x)` or `o.a.b = 1`, now fails before it runs and gives a fix. Before, the change was lost with no message.
