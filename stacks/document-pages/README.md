# document-pages (APIARY-4726)

Draws the pages of captured PDF files as still pictures
([`payload-analysis/document-pages`](../../payload-analysis/document-pages/pages.py)).
It looks at the folders of captured and uploaded files every five minutes and keeps the
pictures of the newest 200 documents in the volume `document-pages`; the backend's API
reads them. Files that Zeek cuts out of traffic have names of their own; there every file
that starts like a PDF counts. Each file is read once, at most 1000 new ones in a round.

The service has no network but the stack's own internal one (`10.200.81.0/24`).
Nothing here waits for it: without it the dashboard says that there are no pictures yet.

## Rollback

`stackctl rollback document-pages`, or remove the service; the pictures can be drawn
again from the files at any time.
