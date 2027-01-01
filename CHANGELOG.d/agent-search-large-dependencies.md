section: Fixed
* The agent can now find project files when `node_modules`, `target`, or a Python virtual environment has thousands of files. Earlier the search used its file limit in these directories and returned no match for files in directories such as `src`.
