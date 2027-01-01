section: Fixed

* The relay `GET /api/v1/media/<rel>` route now returns the whole file when the request has no `Range` header.
* Before this fix, a file over `4 MiB` returned `200 OK` with only the first `4 MiB`.
