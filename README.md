> **Unofficial fork.** This is a fork of [openappsec/smartsync-tuning](https://github.com/openappsec/smartsync-tuning), maintained for use with [openappsec-ui](https://github.com/benerages/openappsec-ui) and local management. It is not affiliated with or supported by Check Point. Please report problems with this fork here, not upstream.

## This fork

`docker build -f build/package/Dockerfile -t openappsec-smartsync-tuning .` builds the image. `ghcr.io/benerages/openappsec-smartsync-tuning` has the finished one, for x64; it replaces `ghcr.io/openappsec/smartsync-tuning` without other changes.

Changes to upstream:

- The types of suggestions and decisions are written as the agent and SmartSync read them, `parameterName` and `parameterValue`. Upstream writes them in lowercase letters, so decisions about parameters have no effect. Decisions that are already stored are still recognized; the file for the agent gets the new spelling with the next decision for this parameter, also if it is the same one.
- When suggestions overlap and have the same number of events, the preference for parameter names works.
- The logs of a suggestion can be opened if its title has special characters, such as `it's`.
- Logs are not lost any more when several arrive at once and the table for the day is missing. The service uses at most 10 connections to the database (one more to create it), and closes them.
- The statistics of exceptions work. Upstream stops with an error as soon as a log has the ID of an exception.
- There is one decision for a parameter, URL or source, also if it is suggested for two severities. Upstream stores two, which can contradict each other.
- What was decided and learned is found with local management: the service looks under the tenant ID that all locally managed agents have. `QUERY_TENANT` sets another one.
- Requests without a value no longer lead to the suggestion `<nil>`.
- If the storage cannot save or read a decision, the answer is an error.
- The password of the database is neither in the log nor in the answers of `/configuration`, and may contain any character. Enter it as it is, not encoded for a URL.
- The log level is `info`. Upstream uses `debug`, which writes much more into the log. `LOG_LEVEL=debug` turns it on again.
- Built with current versions of Go and Alpine, and with updated libraries. Upstream uses Go 1.18 and Alpine 3.13, which no longer get fixes.
- `.github/`: unit tests, a test with the other services, and the image.

Known and not changed: the learning level stays at "Graduate" with local management, because the service cannot read the local policy. This only concerns the display. Upstream's only tests, those of `internal/pkg/policy`, fail for the same reason, and the unused package `internal/app/tuningdomain/v1` does not compile. The workflow runs the tests of this fork.

---

<div align=center>
<img src="https://i2-s3-ui-static-content-prod-10.s3.eu-west-1.amazonaws.com/elpis/tree-no-bg-256.png" width="100" height="100"> 
<h1>openappsec/smartsync-tuning</h1>
</div>

## About

open-appsec is a machine learning security engine that preemptively and automatically prevent threats against Web Application & APIs.

open-appsec smartsync-tuning service is in charge of correlating data from multiple agent instances and create tuning suggestions that will help improve appsec learning model.

## open-appsec smartsync-tuning service compilation instructions

### Prequisites

In order to build the service process - golang 1.26 or newer must be deployed on build machine.
Instructions how to install golang can be found here: https://go.dev/doc/install

(The above is not needed when building the service as a container)

### Compiling smartsync-tuning service process

1. Clone this repository 
2. Build using golang

```bash
 $ git clone https://github.com/benerages/openappsec-smartsync-tuning.git
 $ cd openappsec-smartsync-tuning/
 $ go build -o server ./cmd/server/main.go
```

### Building smartsync-tuning service container

1. Clone this repository 
2. Build docker image using docker client

```bash
 $ git clone https://github.com/benerages/openappsec-smartsync-tuning.git
 $ cd openappsec-smartsync-tuning/
 $ docker build -f build/package/Dockerfile . -t smartsync-tuning
```

## License
open-appsec/smartsync-tuning is open source and available under the Apache 2.0 license.

