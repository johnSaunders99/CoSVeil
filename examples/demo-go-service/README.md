# Night-shift service · Go

**100% synthetic demo data.** The booking rules, wire records, SQL and placeholder password in `settings.properties` are invented; the service does not use real credentials.

With Go 1.17+, `go build ./...` needs no external modules. The service accepts one JSON booking at a time over stdin: `{"reserved":12}` yields `{"free":12}`. A negative or over-capacity reservation returns an error record; malformed JSON exits with a diagnostic. No socket or SQL driver is required.

Run [the end-to-end demo](../README.md) to change the capacity in a temporary copy. The query in `mooring/query.go` documents the database contract without making a connection.
