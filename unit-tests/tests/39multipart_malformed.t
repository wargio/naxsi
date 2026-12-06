#vi:filetype=perl

use lib 'lib';
use Test::Nginx::Socket;

plan tests => repeat_each(1) * blocks();
no_root_location();
no_long_string();
$ENV{TEST_NGINX_SERVROOT} = server_root();
run_tests();

__DATA__
=== TEST 0: malformed content-disposition, not whitelisted
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=---------------------------1919886344942015258287623957\r
Content-Length: 176\r
\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=textline\r
\r
hello\r
-----------------------------1919886344942015258287623957--\r
"
--- error_code: 412

=== TEST 1: malformed content-disposition, wl:13, benign
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:13;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=---------------------------1919886344942015258287623957\r
Content-Length: 290\r
\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=textline\r
\r
hello\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=\"other\"\r
\r
world\r
-----------------------------1919886344942015258287623957--\r
"
--- error_code: 200

=== TEST 2: malformed content-disposition, wl:13, payload in malformed part
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:13;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=---------------------------1919886344942015258287623957\r
Content-Length: 200\r
\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=textline\r
\r
az\"><script>alert(1)</script>\r
-----------------------------1919886344942015258287623957--\r
"
--- error_code: 412

=== TEST 3: malformed content-disposition, wl:13, payload in following part
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:13;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=---------------------------1919886344942015258287623957\r
Content-Length: 314\r
\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=textline\r
\r
hello\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=\"other\"\r
\r
az\"><script>alert(1)</script>\r
-----------------------------1919886344942015258287623957--\r
"
--- error_code: 412

=== TEST 4: malformed content-disposition, wl:13, forbidden file in following part
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:13;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=---------------------------1919886344942015258287623957\r
Content-Length: 340\r
\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=textline\r
\r
hello\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=\"datafile\"; filename=\"bla.php\"\r
Content-Type: text/plain\r
\r
buibui\r
-----------------------------1919886344942015258287623957--\r
"
--- error_code: 412

=== TEST 5: unknown content-disposition, wl:13, payload
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:13;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=---------------------------1919886344942015258287623957\r
Content-Length: 196\r
\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: attachment; name=\"x\"\r
\r
az\"><script>alert(1)</script>\r
-----------------------------1919886344942015258287623957--\r
"
--- error_code: 412

=== TEST 6: malformed boundary, wl:14, payload
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:14;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=\"---------------------------1919886344942015258287623957\"\r
Content-Length: 195\r
\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=\"x\"\r
\r
az\"><script>alert(1)</script>\r
-----------------------------1919886344942015258287623957--\r
"
--- error_code: 412

=== TEST 7: malformed boundary, wl:14, benign
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:14;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=\"---------------------------1919886344942015258287623957\"\r
Content-Length: 171\r
\r
-----------------------------1919886344942015258287623957\r
Content-Disposition: form-data; name=\"x\"\r
\r
hello\r
-----------------------------1919886344942015258287623957--\r
"
--- error_code: 200

=== TEST 8: extra content-disposition param, wl:13, forbidden file ext
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:13;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=BOUND\r
Content-Length: 142\r
\r
--BOUND\r
Content-Disposition: form-data; name=\"upload\"; filename=\"probe.php\"; x=y\r
Content-Type: application/octet-stream\r
\r
safe\r
--BOUND--\r
"
--- error_code: 412

=== TEST 9: quoted boundary, wl:13,14, payload
--- user_files
>>> foobar
eh yo
--- main_config
load_module $TEST_NGINX_NAXSI_MODULE_SO;
--- http_config
include $TEST_NGINX_NAXSI_RULES;
--- config
location / {
	 SecRulesEnabled;
	 BasicRule wl:13,14;
	 DeniedUrl "/RequestDenied";
	 CheckRule "$SQL >= 8" BLOCK;
	 CheckRule "$RFI >= 8" BLOCK;
	 CheckRule "$TRAVERSAL >= 4" BLOCK;
	 CheckRule "$XSS >= 8" BLOCK;
	 CheckRule "$UPLOAD >= 8" BLOCK;
	 root $TEST_NGINX_SERVROOT/html/;
	 index index.html index.htm;
	 error_page 405 = $uri;
}
location /RequestDenied {
	 return 412;
}
--- raw_request eval
"POST /foobar HTTP/1.1\r
Host: 127.0.0.1\r
Connection: Close\r
Content-Type: multipart/form-data; boundary=\"BOUND\"\r
Content-Length: 67\r
\r
--BOUND\r
Content-Disposition: form-data; name=\"q\"\r
\r
<\r
--BOUND--\r
"
--- error_code: 412

