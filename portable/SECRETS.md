# Portable USB blocklist and protected files

The following files are generated or machine-specific and must not be committed:

```text
*.key
*.p12
*.pfx
*.pem
*.crt
server.key
client.key
secret*
*.env
.env*
```

Public certificates can be retained if deployment policy permits it, but private
keys and access secrets must never be published.
