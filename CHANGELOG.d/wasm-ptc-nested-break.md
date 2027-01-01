section: Fixed
* `break` and `continue` in a script loop now work after an inner loop ends with `break`. Earlier the script ignored them without an error, so the loop ran too long and the result was wrong.
