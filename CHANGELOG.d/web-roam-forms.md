section: Fixed
* The forms on the Roam web pages now work in a browser. Before, each one answered `403 Forbidden`, because the server accepted only an `Authorization` header, and an HTML form cannot send one. A form now uses the session cookie and a single-use CSRF token.
* Add a Roam button to the navigation of a signed-in Workspace.
