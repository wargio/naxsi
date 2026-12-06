#vi:filetype=perl

use lib 'lib';
use Test::Nginx::Socket;

log_level('error');

plan tests => repeat_each(1) * (blocks() * 2);
no_root_location();
no_long_string();
$ENV{TEST_NGINX_SERVROOT} = server_root();
check_accum_error_log();
run_tests();


__DATA__
=== COND 1: condition-only rule matches (zone VAR)
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
--- request
GET /
--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: ip=127\.0\.0\.1&server=localhost&uri=%2F&config=block&rid=[^&]+&cscore0=\$GEO&score0=8&zone0=VAR&id0=4000001&var_name0=blocked_country@

=== COND 2: condition-only rule does not match
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
--- request
GET /
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 3: negated condition-only rule
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule "if:!$office" "msg:not office" "s:$NEG:8" id:4000003;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
--- request
GET /
--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: .*&cscore0=\$NEG&score0=8&zone0=VAR&id0=4000003&var_name0=office@

=== COND 4: negated condition-only rule does not match
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule "if:!$office" "msg:not office" "s:$NEG:8" id:4000003;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
X-Office: yes
--- request
GET /
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 5: conditional rule is skipped when the condition is false
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
--- request
GET /?a=evil
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 6: conditional rule applies when the condition is true
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
--- request
POST /?a=evil

--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: .*&cscore0=\$EVIL&score0=8&zone0=ARGS&id0=4000002&var_name0=a@

=== COND 7: conditional whitelist applies when the condition is true
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:4000001 "if:$office";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
X-Office: yes
--- request
GET /
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 8: conditional whitelist is ignored when the condition is false
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:4000001 "if:$office";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
--- request
GET /
--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: .*&zone0=VAR&id0=4000001&var_name0=blocked_country@

=== COND 9: conditional whitelist with matchzone (true)
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:1302,1303 "mz:$ARGS_VAR:q" "if:$office";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
X-Office: yes
--- request
GET /?q=<>
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 10: conditional whitelist with matchzone (false)
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:1302,1303 "mz:$ARGS_VAR:q" "if:$office";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
--- request
GET /?q=<>
--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: .*&zone0=ARGS&id0=1302&var_name0=q@

=== COND 11: conditional whitelist with matchzone, other variable
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:1302,1303 "mz:$ARGS_VAR:q" "if:$office";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
X-Office: yes
--- request
GET /?r=<>
--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: .*&zone0=ARGS&id0=1302&var_name0=r@

=== COND 12: conditional whitelist with regex matchzone
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:1302,1303 "mz:$ARGS_VAR_X:^q" "if:$office";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
X-Office: yes
--- request
GET /?qq=<>
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 13: conditional and plain whitelists together
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:4000001 "if:$office";
    BasicRule wl:1302,1303 "mz:$ARGS_VAR:q";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
--- request
GET /?q=<>
--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: .*&cscore0=\$GEO&score0=8&zone0=VAR&id0=4000001&var_name0=blocked_country@

=== COND 14: whitelist without matchzone applies to VAR
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:4000001;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
--- request
GET /
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 15: whitelist with matchzone does not apply to VAR
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:4000001 "mz:ARGS";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
--- request
GET /?a=b
--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: .*&zone0=VAR&id0=4000001&var_name0=blocked_country@

=== COND 16: learning mode
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    LearningMode;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
--- request
GET /
--- error_code: 200
--- error_log eval
qr@NAXSI_FMT: .*&config=learning&.*&zone0=VAR&id0=4000001&var_name0=blocked_country@

=== COND 17: extensive log reports the variable value
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
set $naxsi_extensive_log 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
--- request
GET /
--- error_code: 412
--- error_log eval
qr@NAXSI_EXLOG: ip=127\.0\.0\.1&server=localhost&rid=[^&]+&uri=%2F&id=4000001&zone=VAR&var_name=blocked_country&content=1@

=== COND 18: JSON log
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
set $naxsi_json_log 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
--- request
GET /
--- error_code: 412
--- error_log eval
qr@"zone0":"VAR","id0":4000001,"var_name0":"blocked_country"@

=== COND 19: whitelist log for conditional whitelist
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
set $naxsi_whitelist_log 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule wl:4000001 "if:$office";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
X-Office: yes
--- request
GET /
--- error_code: 200
--- error_log eval
qr@NAXSI_WLLOG: .*&id=4000001&zone=VAR&var_name=blocked_country&wl=[^&]+%3A[0-9]+@

=== COND 20: server level set is visible to naxsi
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
set $srv_flag 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    BasicRule "if:$srv_flag" "s:$NEG:8" id:4000004;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
--- request
GET /
--- error_code: 412
--- error_log eval
qr@NAXSI_FMT: .*&zone0=VAR&id0=4000004&var_name0=srv_flag@

=== COND 21: location level set runs after naxsi (not visible)
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    CheckRule "$EVIL >= 8" BLOCK;
    CheckRule "$NEG >= 8" BLOCK;
    CheckRule "$XSS >= 8" BLOCK;
    set $loc_flag 1;
    BasicRule "if:$loc_flag" "s:$NEG:8" id:4000005;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: US
--- request
GET /
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 22: conditional whitelist inherited by nested location
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    BasicRule wl:4000001 "if:$office";
    location /nested {
        return 200;
    }
    root $TEST_NGINX_SERVROOT/html/;
}
location /RequestDenied {
    return 412;
}
--- more_headers
X-Country: CN
X-Office: yes
--- request
GET /nested
--- error_code: 200
--- no_error_log
NAXSI_FMT

=== COND 23: naxsi_match variable
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
map $http_x_country $blocked_country {
    US      0;
    UY      0;
    default 1;
}
map $http_x_office $office {
    yes     1;
    default 0;
}
map $request_method $is_write {
    POST    1;
    PUT     1;
    default 0;
}
include $TEST_NGINX_NAXSI_RULES;
MainRule "if:$blocked_country" "msg:country not allowed" "s:$GEO:8" id:4000001;
MainRule "if:$is_write" "str:evil" "mz:ARGS|BODY" "msg:evil on writes" "s:$EVIL:8" id:4000002;
--- config
location / {
    LearningMode;
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$GEO >= 8" BLOCK;
    return 200 "$naxsi_match";
}
location /RequestDenied {
    return 412 "$naxsi_match";
}
--- more_headers
X-Country: CN
--- request
GET /
--- error_code: 200
--- response_body: 4000001:VAR:blocked_country
