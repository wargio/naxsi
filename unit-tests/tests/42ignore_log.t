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
=== TEST 1: IgnoreIP logs the ignored request with config=ignore
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
--- config
location / {
    SecRulesEnabled;
    IgnoreIP "127.0.0.1";
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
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
qr@NAXSI_FMT: ip=127\.0\.0\.1&server=localhost&uri=%2F&config=ignore&rid=[^&]+&cscore0=\$SQL&score0=8&zone0=ARGS&id0=1015&var_name0=uuu@

=== TEST 2: IgnoreCIDR logs the ignored request with config=ignore (json)
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
--- config
set $naxsi_json_log 1;
location / {
    SecRulesEnabled;
    IgnoreCIDR "127.0.0.0/8";
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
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
qr@"config":"ignore"@

=== TEST 3: request not matching IgnoreIP is blocked
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
MainRule "str:," "msg:, in stuff" "mz:BODY|URL|ARGS" "s:$SQL:8" id:1015;
--- config
location / {
    SecRulesEnabled;
    IgnoreIP "1.2.3.4";
    DeniedUrl "/RequestDenied";
    CheckRule "$SQL >= 8" BLOCK;
    root $TEST_NGINX_SERVROOT/html/;
    index index.html index.htm;
}
location /RequestDenied {
    return 412;
}
--- request
GET /?uuu=b,c
--- error_code: 412
--- no_error_log
config=ignore
