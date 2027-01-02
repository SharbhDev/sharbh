section: Fixed
* The diff review of the desktop app now shows a removed line that starts with `-- `, such as a comment in SQL or Lua. You can also accept or reject its hunk. Before, the app read the line as a file header, left it out of the review, and refused the hunk.
