# NLog.Targets.HttpClient

[![Version](https://badge.fury.io/nu/NLog.Targets.HttpClient.svg)](https://www.nuget.org/packages/NLog.Targets.HttpClient)
[![CI](https://github.com/NLog/NLog.Targets.Network/actions/workflows/ci.yml/badge.svg)](https://github.com/NLog/NLog.Targets.Network/actions/workflows/ci.yml)


The NLog `HttpClient` target sends log events to HTTP or HTTPS endpoints.

* Supports HTTP POST, GET, and custom HTTP methods.
* Supports batching multiple log events into a single HTTP request.
* Supports batching as JSON arrays or newline-delimited JSON (NDJSON).
* Supports GZip compression.
* Supports custom request headers.
* Supports HTTP authentication.
* Supports client certificates (mTLS).
* Supports HTTP proxies.

If you have trouble with output, check [NLog InternalLogger](https://github.com/NLog/NLog/wiki/Internal-Logging) for clues. See also [Troubleshooting NLog](https://github.com/NLog/NLog/wiki/Logging-Troubleshooting).

## Register Extension

The `HttpClient` type alias is available in an `NLog.config` file after registering the extension:

```xml
<extensions>
    <add assembly="NLog.Targets.HttpClient"/>
</extensions>
```

Alternatively, register it in code using the [fluent configuration API](https://github.com/NLog/NLog/wiki/Fluent-Configuration-API):

```csharp
LogManager.Setup().SetupExtensions(ext => {
    ext.RegisterTarget<NLog.Targets.HttpClientTarget>();
});
```

## Configuration Examples

`HttpClient` and [JsonLayout](https://github.com/NLog/NLog/wiki/JsonLayout) can be used together to send structured log events to HTTP endpoints that accept JSON or newline-delimited JSON (NDJSON), including log collectors such as Fluentd, Fluent Bit, Logstash, and Vector.

### NLog.config

```xml
<nlog xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<extensions>
  <add assembly="NLog.Targets.HttpClient"/>
</extensions>

<targets>
  <target xsi:type="HttpClient"
    name="http"
    url="https://example.com:9880/logs_api"
    contentType="application/x-ndjson"
    batchSize="100">
    <header name="User-Agent" layout="NLog-Http-${appdomain:friendly}" />
    <layout xsi:type="JsonLayout" includeEventProperties="true">
      <attribute name="timestamp" layout="${date:format=o:universalTime=true}" />
      <attribute name="level" layout="${level}" />
      <attribute name="message" layout="${message:withException=true}" />
      <attribute name="hostname" layout="${hostname}" />
      <attribute name="application" layout="${processname}" />
    </layout>
  </target>
</targets>

<rules>
    <logger name="*" minlevel="Info" writeTo="http" />
</rules>
</nlog>
```

### appsettings.json

Requires the [NLog.Extensions.Logging](https://www.nuget.org/packages/NLog.Extensions.Logging) package (or NLog.Extensions.Hosting) to load the `NLog` section.

```json
{
  "NLog": {
    "extensions": [
      { "assembly": "NLog.Targets.HttpClient" }
    ],
    "targets": {
      "http": {
        "type": "HttpClient",
        "url": "https://example.com:9880/logs_api",
        "contentType": "application/x-ndjson",
        "batchSize": 100,
        "headers": [
          { "name": "User-Agent", "layout": "NLog-Http-${appdomain:friendly}" }
        ],
        "layout": {
          "type": "JsonLayout",
          "includeEventProperties": true,
          "attributes": [
            { "name": "timestamp", "layout": "${date:format=o:universalTime=true}" },
            { "name": "level", "layout": "${level}" },
            { "name": "message", "layout": "${message:withException=true}" },
            { "name": "hostname", "layout": "${hostname}" },
            { "name": "application", "layout": "${processname}" }
          ]
        }
      }
    },
    "rules": [
      { "logger": "*", "minLevel": "Info", "writeTo": "http" }
    ]
  }
}
```

### Fluent Configuration API
```csharp
var logger = NLog.LogManager.Setup().LoadConfiguration(cfg => {
    cfg.ForLogger()
        .FilterMinLevel(NLog.LogLevel.Info)
        .WriteTo(new NLog.Targets.HttpClientTarget
        {
            Url = "https://example.com:9880/logs_api",
            BatchSize = 100,
            ContentType = "application/x-ndjson",
            Layout = new NLog.Layouts.JsonLayout
            {
                IncludeEventProperties = true,
                Attributes =
                {
                    new JsonAttribute("timestamp", "${date:format=o:universalTime=true}"),
                    new JsonAttribute("level", "${level}"),
                    new JsonAttribute("message", "${message:withException=true}"),
                    new JsonAttribute("hostname", "${hostname}"),
                    new JsonAttribute("application", "${processname}"),
                }
            }
        });
}).GetCurrentClassLogger();
```

## Configuration Parameters

| Parameter                | Default             | Description                                                                       |
| ------------------------ | ------------------- | ----------------------------------------------------------------------------------|
| _url_                    | Required            | Endpoint URL for HTTP or HTTPS requests.                                          |
| _layout_                 | Required            | Layout used to render log events into the HTTP request body.                      |
| _httpMethod_             | `POST`              | HTTP method used when sending requests.                                           |
| _contentType_            | `application/json`  | Value of the HTTP Content-Type header.                                            |
| _headers_                |                     | Additional HTTP request headers.                                                  |

| Batching and Retry       | Default             | Description                                                                       |
| ------------------------ | ------------------- | ----------------------------------------------------------------------------------|
| _batchSize_              | `1`                 | Maximum number of log events per HTTP request payload. Increase on high-latency connections. |
| _compress_               | `None`              | Optional compression of the HTTP request payload. Supports `None`, `GZip`, and `GZipFast`. |
| _lineEnding_             | `LF`                | Line separator used between log events when batching.                             |
| _batchAsJsonArray_       | `false`             | Wraps batched log events in a JSON array instead of separating them with `lineEnding`. |
| _maxPayloadSizeBytes_    | `40960`             | Maximum payload size in bytes before splitting into multiple HTTP requests when using `batchSize`. |
| _taskDelayMilliseconds_  | `1`                 | Delay before processing queued log events. Increasing value can improve batching. |
| _taskTimeoutSeconds_     | `150`               | Maximum lifetime in seconds for the entire task performing the HTTP request.      |
| _retryCount_             | `0`                 | Number of retry attempts for failed write operations.                             |
| _retryDelayMilliseconds_ | `2500`              | Initial delay before retry after failed request. Delay doubles for each retry.    |
| _queueLimit_             | `10000`             | Maximum number of pending log events allowed in the internal queue.               |
| _overflowAction_         | `Discard`           | Action taken when the internal queue reaches its limit (Grow / Block / Discard).  |


| Network and Security     | Default             | Description                                                                       |
| ------------------------ | ------------------- | ----------------------------------------------------------------------------------|
| _keepAlive_              | `true`              | Keeps HTTP connections open for reuse by subsequent requests for better performance. |
| _expect100Continue_      | `false`             | Enables the HTTP 100-Continue handshake before sending the request body, but can increase latency. |
| _sendTimeoutSeconds_     | `30`                | HTTP request timeout in seconds.                                                  |
| _networkUserName_        |                     | Username for HTTP authentication. Explicit blank value (`networkUserName=""`) means default NTLM credentials. |
| _networkPassword_        |                     | Password for HTTP authentication.                                                 |
| _sslCertificateFile_     |                     | Client certificate file used for mutual TLS authentication.                       |
| _sslCertificatePassword_ |                     | Password for the client certificate file.                                         |
| _sslCertificateThumbprint_ |                   | Thumbprint of a client certificate from X509Store (CurrentUser, then LocalMachine). Alternative to `sslCertificateFile`. |
| _proxyUrl_               |                     | Proxy server URL.                                                                 |
| _proxyUser_              |                     | Proxy authentication username.                                                    |
| _proxyPassword_          |                     | Proxy authentication password.                                                    |

## Splunk HTTP Event Collector (HEC)

`SplunkLayout` from the [NLog.Targets.Network](https://www.nuget.org/packages/NLog.Targets.Network) package can be used together with the `HttpClient` target to send events to the Splunk HEC `/services/collector/event` endpoint using newline-delimited JSON (NDJSON).

[SplunkLayout](https://github.com/NLog/NLog/wiki/SplunkLayout) renders the complete HEC event, including the outer `time`, `host`, `source`, `sourcetype`, `index`, and nested `event` fields.

The `Authorization` header is mandatory for Splunk HEC: `Authorization: Splunk <hec-token>`

```xml
<nlog xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<extensions>
  <add assembly="NLog.Targets.HttpClient"/>
  <add assembly="NLog.Targets.Network"/>
</extensions>
<targets>
  <target xsi:type="HttpClient"
    name="splunk"
    url="https://splunk-host:8088/services/collector/event"
    batchSize="100">
    <header name="Authorization" layout="Splunk ${configsetting:Splunk.Token}" />
    <layout xsi:type="SplunkLayout" />
  </target>
</targets>
<rules>
    <logger name="*" minlevel="Info" writeTo="splunk" />
</rules>
</nlog>
```

## OpenSearch Bulk API

`EcsLayout` from the [Elastic.CommonSchema.NLog](https://www.nuget.org/packages/Elastic.CommonSchema.NLog) can be used together with the `HttpClient` target to send ECS-formatted log events to OpenSearch using the Bulk API.

`EcsLayout` produces the ECS-formatted JSON document, while [CompoundLayout](https://github.com/NLog/NLog/wiki/CompoundLayout) adds the Bulk API action metadata. The `&#xA;` is an explicit LF required to separate the action and document lines in the NDJSON payload for Bulk API. The URL `/logs/_bulk` supplies the default target index, so the Bulk API action does not need to provide an `index` value.

```xml
<nlog xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<extensions>
  <add assembly="NLog.Targets.HttpClient"/>
  <add assembly="Elastic.CommonSchema.NLog"/>
</extensions>
<targets>
  <target xsi:type="HttpClient"
    name="opensearch"
    url="https://localhost:9200/logs/_bulk"
    contentType="application/x-ndjson"
    batchSize="100">
    <layout xsi:type="CompoundLayout">
        <layout xsi:type="SimpleLayout" text="{&quot;index&quot;:{}}&#xA;" />
        <layout xsi:type="EcsLayout" />
    </layout>
  </target>
</targets>
<rules>
    <logger name="*" minlevel="Info" writeTo="opensearch" />
</rules>
</nlog>
```

For production use, consider targeting a write index alias managed by your rollover/index lifecycle strategy rather than a permanently fixed index name. Authentication can be configured using the standard `HttpClient` target authentication and header options.

Note that the OpenSearch Bulk API can return HTTP 200 even when some bulk operations fail. The HttpClient target retries requests based on the HTTP status code, but does not inspect the Bulk API response body for per-document failures.

Log export depends on an in-memory queue, so log events can be lost if the application crashes or exits without a proper flush or shutdown. For stronger delivery guarantees, consider using [Elastic.CommonSchema.NLog](https://www.nuget.org/packages/Elastic.CommonSchema.NLog) with the NLog FileTarget, then use **Fluent Bit** (AWS FireLens) or **Data Prepper** to forward the logs to OpenSearch.

## Client Certificates (mTLS)

Mutual TLS authentication can be enabled using a client certificate:

```xml
<target xsi:type="HttpClient"
        name="http"
        url="https://secure.example.com/logs"
        sslCertificateFile="client.pfx"
        sslCertificatePassword="secret" />
```

Alternatively, load the client certificate from the Windows certificate store by thumbprint:

```xml
<target xsi:type="HttpClient"
        name="http"
        url="https://secure.example.com/logs"
        sslCertificateThumbprint="A1B2C3D4E5F6..." />
```

## Retry Behavior

The target treats the following HTTP response status codes as transient failures, that can be retried:

* 408 Request Timeout
* 429 Too Many Requests
* 5xx Server Errors

Client-side failures such as `400 Bad Request` are not retried.

## Notes

* The target internally reuses a single `HttpClient` instance to take advantage of connection pooling.
* The `HttpClient` instance is periodically recycled (every 5 minutes) to detect DNS changes while still benefiting from pooled connections.
