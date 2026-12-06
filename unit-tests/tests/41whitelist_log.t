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
=== WL LOG 1: ARGS_VAR whitelist, NAXSI_WLLOG
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
--- config
set $naxsi_whitelist_log 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
    BasicRule wl:1015 "mz:$ARGS_VAR:uuu";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- request
GET /?uuu=b,c
--- error_code: 200
--- error_log eval
qr@NAXSI_WLLOG: ip=127\.0\.0\.1&server=localhost&location=%2F&rid=[^&]+&uri=%2F&id=1015&zone=ARGS&var_name=uuu&wl=[^&]+%3A[0-9]+@

=== WL LOG 2: whitelist log disabled by default
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
--- config
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
    BasicRule wl:1015 "mz:$ARGS_VAR:uuu";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- request
GET /?uuu=b,c
--- error_code: 200
--- no_error_log
NAXSI_WLLOG

=== WL LOG 3: rule disabled by whitelist without matchzone
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
--- config
set $naxsi_whitelist_log 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
    BasicRule wl:1015;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- request
GET /?uuu=b,c
--- error_code: 200
--- error_log eval
qr@NAXSI_WLLOG: .*&id=1015&zone=ARGS&var_name=uuu&wl=[^&]+%3A[0-9]+@

=== WL LOG 4: regex matchzone whitelist
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
--- config
set $naxsi_whitelist_log 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
    BasicRule wl:1015 "mz:$ARGS_VAR_X:^uu";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- request
GET /?uuu=b,c
--- error_code: 200
--- error_log eval
qr@NAXSI_WLLOG: .*&id=1015&zone=ARGS&var_name=uuu&wl=[^&]+%3A[0-9]+@

=== WL LOG 5: merged whitelists report the matching one
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
MainRule "str:;" "msg:; in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1008;
--- config
set $naxsi_whitelist_log 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
    BasicRule wl:1015 "mz:$ARGS_VAR:uuu";
    BasicRule wl:1008 "mz:$ARGS_VAR:uuu";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- request
GET /?uuu=b;c
--- error_code: 200
--- error_log eval
qr@NAXSI_WLLOG: .*&id=1008&zone=ARGS&var_name=uuu&wl=[^&]+%3A[0-9]+@

=== WL LOG 6: JSON whitelist log
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
--- config
set $naxsi_json_log 1;
set $naxsi_whitelist_log 1;
location / {
    SecRulesEnabled;
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
    BasicRule wl:1015 "mz:$ARGS_VAR:uuu";
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- request
GET /?uuu=b,c
--- error_code: 200
--- error_log eval
qr@"location":"/","rid":"[^"]+","uri":"/","id":1015,"zone":"ARGS","var_name":"uuu","wl":"[^"]+:[0-9]+"@
