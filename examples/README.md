# Night shift: three synthetic services, one real edit

The port, bookings, passwords and messages are **100% synthetic**. Nothing here comes from an employer or a production system. The change request: raise the night shift's capacity from **24 to 36** without giving the reviewer the original service name, credentials or Chinese comments.

From the CoSVeil checkout, use the runner for your platform:

```powershell
.\examples\run-demo.ps1
# To test a downloaded and verified binary instead:
.\examples\run-demo.ps1 -Cosveil 'C:\tools\cosveil.exe'
```

```sh
sh examples/run-demo.sh
# Or: COSVEIL_BIN=/path/to/cosveil sh examples/run-demo.sh
```

If Windows defaults to blocking local scripts and your organization permits them, you can run this reviewed local file in a single process: `powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\examples\run-demo.ps1`. This does not change machine or user policy.

Both run the Java, Go and Python/Protobuf cases. You need Git and a v2.0 executable (the runners look in `target/release` and on `PATH`). No model, service account, Maven, Go compiler, Python or internet access is needed for this walkthrough. If building CoSVeil yourself, run `cargo build --locked --release` first.

## What to look for

Each run prints a **new temporary directory**. Only files in [the fixture input list](demo-inputs.txt) are copied, not any extra configuration, build output or vault you may have created beside them. Inside each case:

- **`original/`** is the only copy with real fixture names and private metadata. The runner locks its vault with a public, demo-only passphrase; it never unlocks it on disk.
- **`shadow/`** contains the L3 export and its local Git baseline. Only the policy and the selected resources are full-content targets; automatically included source and schema dependencies are read-only skeletons. A skeleton is review context, not runnable application logic.
- **`handoff/`** is the audited, Git-free copy. **`audit.html`**, beside it, describes the copy *before* the simulated edit. Read it in a browser with no network access. The report is not part of the handoff.
- The outgoing question names the **same alias** you see in the exported policy. The reply translates back to `MooringPolicy`. Fresh original copies get fresh vaults; aliases will differ between runs.
- The runner writes a web-style unified diff to `reply.diff` beside the handoff. `ingest` previews its original-side effect, checks that neither tree changed, then updates the shadow and original. The handoff stays as audited. The original's Chinese comment survives. Neither the files under `examples/` nor your working project's vault are edited.

Keep the temporary copy if you want to explore; delete **only that printed directory** when finished. Do not reuse the passphrase or fixture credentials.

## Run the original services

The two services implement the same capacity rule using different transports. These commands are optional and are **not** run by the walkthrough. Run them in a disposable copy of the relevant fixture, not in the handoff.

**[Java / Spring / MyBatis](demo-java-spring/)** — a Spring command-line worker opens an in-memory H2 database. YAML selects the local data source; two night bookings in `data.sql` reserve 7 and 5 units. MyBatis reads their sum through `MooringMapper.xml`. The original prints **`night: 12 free`**, or **`night: 24 free`** after the restored edit. With JDK 11 and the pinned Maven dependencies/plugins already cached:

```sh
mvn -o compile dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
java -cp "target/classes:$(cat target/classpath.txt)" demo.harbor.DispatchApplication
```

In Windows PowerShell, use the Windows classpath separator:

```powershell
mvn -o compile dependency:build-classpath '-Dmdep.outputFile=target/classpath.txt'
java -cp "target/classes;$((Get-Content -Raw target/classpath.txt).Trim())" demo.harbor.DispatchApplication
```

`mvn -o compile spring-boot:run` is a shorter alternative if the Spring Boot Maven plugin and its dependencies are cached too. Offline mode intentionally refuses to fetch missing artifacts. The old framework versions are part of this isolated compatibility example, not a production service template.

**[Python / FastAPI with a Protobuf contract](demo-python-fastapi/)** — the handler shares the booking vocabulary with a schema that imports a second local contract. The export includes Python and Protobuf skeletons; no server or code generator runs.

**[Go / standard-stream service](demo-go-service/)** — one JSON booking in, one decision out. The `mooring` package includes JSON/DB struct tags, a parameterized SQL query for an adapter and a typed error; a Go build constraint selects the entrypoint. The demo has no external modules, driver or listening socket. With Go 1.17+:

```sh
GOPROXY=off GOSUMDB=off go build ./...
printf '%s\n' '{"reserved":12}' '{"reserved":50}' | GOPROXY=off GOSUMDB=off go run .
```

Before editing: `{"free":12}` then `{"free":0,"error":"outside capacity"}`. After restore, the first response is `{"free":24}`; the second still rejects the request.
