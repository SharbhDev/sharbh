section: Fixed
* `apply_patch` now accepts text with line breaks and tabs in `old_text` and `new_text`. Before, each such call was denied.
* The model now gets the reason when a tool call is denied before it runs, so the model can correct the call.
