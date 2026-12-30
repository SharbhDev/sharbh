section: Fixed
* In the desktop editor, format, rename, and code actions of a language server no longer change the wrong place after a paste, a new line, or a different edit that the server did not get.
* If a file changes before the answer of the server arrives, the editor now changes nothing in any file and says so. Earlier a rename could be wrong in some files.
