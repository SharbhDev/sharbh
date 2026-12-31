section: Fixed
* `/undo` and `srx sessions revert` now restore the files of the turn that they remove. Before, each undo restored the newest file edits, so an undo of a question also reverted the code of the turn before it, and a second undo did not reach the earlier edits.
* A redo now applies exactly the file edits that the undo reverted.
