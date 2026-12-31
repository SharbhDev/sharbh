section: Fixed
* An undo (`Cmd+Z`) in the desktop editor no longer damages the text after a completion, a prediction, an inline assistant edit, a format, a rename, or a project replace. Before, the undo history did not know about these changes, so the next undo wrote to the wrong place in the file.
* Each of these changes is now one undo step, and a redo applies it again.
