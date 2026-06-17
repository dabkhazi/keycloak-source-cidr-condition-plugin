# keycloak-source-cidr-condition-plugin

Keycloak conditional authenticator plugin that evaluates the request source IP against one or more CIDR ranges.

## Features

- conditional authenticator for Keycloak authentication flows
- CIDR matching for IPv4 and IPv6
- optional source IP extraction from HTTP header (for reverse proxy scenarios)
- optional regex extraction from the header value
- boolean negation of the final result

## Configuration options

- **Allowed CIDR list** — CIDR ranges separated by commas, semicolons or new lines
- **Source IP header** — optional header name, for example `X-Forwarded-For`
- **Header value regex** — optional regex to extract IP from header value; if a capturing group exists, `group(1)` is used
- **Negate result** — inverts a valid CIDR non-match into a match

## Examples

### 1. Use connection remote address

- Allowed CIDR list: `10.0.0.0/8, 192.168.1.0/24`
- Source IP header: empty
- Negate result: `false`

### 2. Use first IP from X-Forwarded-For

- Allowed CIDR list: `203.0.113.0/24`
- Source IP header: `X-Forwarded-For`
- Header value regex: empty

If header value is `203.0.113.10, 10.1.2.3`, the plugin uses `203.0.113.10`.

### 3. Extract IP via regex from custom header

- Source IP header: `X-Client-Address`
- Header value regex: `addr=([^;]+)`

If header value is `user=abc;addr=198.51.100.77;proto=https`, the plugin extracts `198.51.100.77`.

## Build

```bash
mvn clean package
```

## Deploy to Keycloak

Copy the resulting JAR to the Keycloak providers directory:

```bash
cp target/source-cidr-condition-plugin-*.jar /opt/keycloak/providers/
```

Then rebuild or restart Keycloak depending on your distribution, for example:

```bash
/opt/keycloak/bin/kc.sh build
/opt/keycloak/bin/kc.sh start
```

## Usage in authentication flow

1. Open **Authentication** in the Keycloak Admin Console.
2. Create or edit a flow/subflow with requirement **Conditional**.
3. Add execution **Condition - Source CIDR**.
4. Keep the execution requirement as **Required** unless you want to disable the condition.
5. Configure CIDR list and optional source header settings.

## Notes

- Behind reverse proxy, trust only headers injected by your own ingress or proxy.
- `Negate result` is applied only after a valid CIDR evaluation. Empty CIDR lists, invalid CIDR entries, invalid header regex, failed header extraction, and unresolved source IPs always evaluate to `false`.
