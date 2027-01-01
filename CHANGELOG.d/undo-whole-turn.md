section: Fixed
* `/undo` now removes one full turn: the prompt, the answer, and the edits. Before, the first `/undo` removed only the answer, so the model got the old prompt again, and a second `/undo` was necessary.
* A new prompt now clears the redo history. Before, `/redo` after a new turn applied the discarded edits again and mixed two histories in one chat.
* The turn count of `/undo` and `/redo` now counts turns. Before, it counted the prompt and the answer as two turns.
