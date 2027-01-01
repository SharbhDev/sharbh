section: Fixed

* The web server now skips a `Cookie` pair without `=`, or an empty `;;` segment, and still reads a valid `srx_session` cookie after it.
