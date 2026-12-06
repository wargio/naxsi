# **OWASP CRS rules for Naxsi**

Naxsi ships a set of rules converted from the [OWASP CRS (Core Rule Set)](https://github.com/coreruleset/coreruleset) project, available under the `naxsi_rules/crs` folder.

The CRS is written for ModSecurity (SecLang), which works very differently from Naxsi; for this reason only the subset of CRS rules that can be expressed as Naxsi [rules](rules.md) is converted, see [limitations](#limitations).

The CRS version used to generate the rules, as well as the paranoia level, is stored in `naxsi_rules/crs/VERSION`.

> ⚠️ Warning
>
> These rules are generated automatically; it is strongly recommended to run them in [learning mode](directives.md#learningmode) on your real traffic before enabling the blocking mode, and to add the needed [whitelists](whitelist.md).

## **Content of the folder**

- `*.rules`: The converted rules (`MainRule` directives), one file per CRS file, for example `request-942-application-attack-sqli.rules`.
- `checkrules.conf`: The [`CheckRule`](directives.md#checkrule) directives for the scores used by the converted rules (`$SQL`, `$XSS`, `$RCE`, etc..).
- `libinjection.conf`: Enables the libinjection support ([`LibInjectionSql`](directives.md#libinjectionsql) and [`LibInjectionXss`](directives.md#libinjectionxss)), which replaces the CRS `@detectSQLi` and `@detectXSS` operators.
- `method-enforcement.example.conf`: Example of how to restrict the allowed HTTP methods in NGINX (CRS rule `911100` cannot be converted).
- `skipped.txt`: List of the CRS rules that were **not** converted and the reason.
- `crs-machinery.notes`: Notes about the CRS files that are only used by ModSecurity internally (anomaly scoring, exclusions, etc..).
- `include.example.conf`: Example of NGINX configuration which loads all the converted rules (replace `/etc/nginx/naxsi/crs` with the actual folder).
- `VERSION`: CRS repository, tag, commit and paranoia level used to generate the rules.

## **Configuration**

The rules (`*.rules`) must be loaded in the `http` block, while the score checks (`checkrules.conf`) must be added to each protected `location` block.

```
http {
    include /etc/nginx/naxsi_core.rules;
    # OWASP CRS rules converted to naxsi
    include /etc/nginx/naxsi/crs/*.rules;

    server {
        listen 80;
        server_name example.com;

        location / {
            SecRulesEnabled;
            LibInjectionSql;
            LibInjectionXss;
            DeniedUrl "/RequestDenied";

            # naxsi core rules scores
            CheckRule "$SQL >= 8" BLOCK;
            CheckRule "$RFI >= 8" BLOCK;
            CheckRule "$TRAVERSAL >= 5" BLOCK;
            CheckRule "$UPLOAD >= 5" BLOCK;
            CheckRule "$XSS >= 8" BLOCK;
            CheckRule "$UWA >= 8" BLOCK;
            CheckRule "$EVADE >= 8" BLOCK;

            # OWASP CRS rules scores
            include /etc/nginx/naxsi/crs/checkrules.conf;

            proxy_pass http://internal-ip-address:80;
        }

        location /RequestDenied {
            internal;
            return 403;
        }
    }
}
```

> ℹ️ Info
>
> When a score is defined both by `checkrules.conf` and by another `CheckRule` (for example `$TRAVERSAL`), both checks are applied, thus the lowest threshold is the one that blocks the request.

The [Docker image](https://github.com/wargio/naxsi/pkgs/container/naxsi) already contains these rules under `/nginx/naxsi/crs/` and enables them in its default configuration.

## **Rule identifiers and whitelists**

Each converted rule keeps the CRS rule identifier, which is also reported in the rule message (`msg:CRS <id> ...`), so the [logs](logs.md) can be easily matched to the original CRS rule.

Some CRS rules are converted into more than one Naxsi rule:

- When a CRS rule targets both the variable names and their content, the rule matching the **names** uses the identifier `<crs id> + 500000`, for example CRS rule `920270` becomes `920270` (content) and `1420270` (names).
- When a CRS regular expression is too long for NGINX, the rule is split in multiple parts: the first part keeps the CRS identifier, while the part `<N>` (starting from `2`) uses the identifier `<crs id> * 100 + <N>`, for example CRS rule `930120` part 2 becomes `93012002`; the names variant of the part `<N>` uses `<crs id> * 100 + 50 + <N>`.

The rules can be [whitelisted](whitelist.md) like any other Naxsi rule, for example:

```
BasicRule wl:942100 "mz:$ARGS_VAR:search";
```

## **Limitations**

Naxsi and ModSecurity have a very different design, thus the converted rules do not behave exactly like the original CRS rules:

- Only the rules up to **paranoia level 1** are converted by default.
- The CRS anomaly scoring (`REQUEST-949`/`RESPONSE-959`) is replaced by the per-family Naxsi scores defined in `checkrules.conf`.
- Rules using ModSecurity internals (`TX` variables, `ctl`, `skipAfter`, counters like `&ARGS`, etc..) are not converted.
- Chained CRS rules are converted using only the first rule of the chain, and only when it does not match legitimate traffic on its own.
- Some ModSecurity transformations (for example `t:htmlEntityDecode` or `t:cmdLine`) are not available in Naxsi; the affected rules are still converted and their message contains `[LOST t:...]`.
- Naxsi cannot inspect responses: the CRS data leakage rules (`RESPONSE-95x`) are applied to the request instead (their message contains `adapted CRS response→request`).
- The CRS `ARGS` variable covers both the query string and the body; the converted rules use the `ARGS` and `BODY` [matchzones](matchzones.md).

The full list of the CRS rules that were not converted, with the reason, is available in `naxsi_rules/crs/skipped.txt`.

## **Updating the rules**

The rules are generated by the `tools/crs2naxsi.py` tool; the `.scripts/crs-update.sh` script downloads the CRS repository, converts the rules and replaces the content of `naxsi_rules/crs`:

```bash
# convert the latest CRS release (paranoia level 1)
.scripts/crs-update.sh

# convert a specific CRS release
.scripts/crs-update.sh v4.31.0

# convert the rules up to paranoia level 2
.scripts/crs-update.sh -p 2 v4.31.0
```

> 📣 Important
>
> Higher paranoia levels contain stricter rules which are more likely to block legitimate traffic.

## **License**

The OWASP CRS is distributed under the [Apache License 2.0](../LICENSES/Apache-2.0.txt), and so are the rules converted from it:

- Copyright (c) 2006-2020 Trustwave and contributors.
- Copyright (c) 2021-2026 CRS project.

# Go Back

[Table of Contents](index.md).
