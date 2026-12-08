"""Offline tests for the ePortal client and its Windows integration points."""

import contextlib
import io
import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
import urllib.response
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import campus_keepalive as app


REPO_ROOT = Path(__file__).resolve().parents[1]
BASE = "http://192.0.2.10/"
OTHER = "http://198.51.100.10/"
QUERY = "wlanuserip=192.0.2.20&name=a%2Bb"
SERVICE = "示例服务 + A"
CREDS = app.Credentials("example+用户", "test-only&密码=sample")
INDEX = BASE + "eportal/index.jsp?" + QUERY
ENDPOINT = BASE + "eportal/InterFace.do?method="
PROBE_URLS = tuple("http://" + host + path for host, path, _ in app.PROBES)
OFFLINE = tuple((url, app.Response(503)) for url in PROBE_URLS)


class ScriptedClient:
    def __init__(self, exchanges):
        self.exchanges = iter(exchanges)
        self.calls = []

    def request(self, url, *, form=None, timeout=None):
        self.calls.append((url, form))
        try:
            expected, reply = next(self.exchanges)
        except StopIteration:
            raise AssertionError("Unexpected HTTP request: " + url) from None
        if expected != url:
            raise AssertionError("Expected {!r}, got {!r}".format(expected, url))
        if isinstance(reply, Exception):
            raise reply
        return reply


def json_response(value, status=200):
    return app.Response(status, json.dumps(value, ensure_ascii=False).encode("utf-8-sig"))


class OfflineCase(unittest.TestCase):
    def setUp(self):
        for target in ("socket.connect", "socket.connect_ex", "getaddrinfo"):
            module = socket.socket if target.startswith("socket.") else socket
            patch = mock.patch.object(module, target.split(".")[-1], side_effect=AssertionError("Network forbidden"))
            patch.start()
            self.addCleanup(patch.stop)

    def local_paths(self):
        temp = tempfile.TemporaryDirectory(prefix=".keepalive-test-", dir=REPO_ROOT)
        self.addCleanup(temp.cleanup)
        return app.DataPaths(Path(temp.name).resolve())


class URLTests(OfflineCase):
    def test_normalizes_host_full_url_ports_and_idna(self):
        cases = {
            "10.0.0.1": "http://10.0.0.1/",
            "  HTTP://192.0.2.10:80/eportal/index.jsp?" + QUERY + "#section ": BASE,
            "192.0.2.10:8080": "http://192.0.2.10:8080/",
            "https://Portal.Example:443/path": "https://portal.example/",
            "https://门户.example/path": "https://xn--zoup46i.example/",
            "http://[2001:0db8::a]:8080/path": "http://[2001:db8::a]:8080/",
            "//192.0.2.10/eportal/index.jsp?" + QUERY: BASE,
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(app.normalize_portal_url(raw), expected)

    def test_rejects_invalid_or_ambiguous_authorities(self):
        invalid = (
            "", "ftp://192.0.2.10/", "http:///eportal/", "http://x:y@192.0.2.10/",
            "192.0.2.10:0", "192.0.2.10:65536", "http://[2001:db8::a]junk/",
            "http://192.0.2.\n10/", "http://192.0.2.10\\@198.51.100.10/",
            "http://%31%39%32.0.2.10/", "http://192.0.2.10:/", "http://bad domain.example/",
        )
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(app.UserError):
                app.normalize_portal_url(value)

    def test_trusted_requires_exact_origin_after_default_port_normalization(self):
        self.assertTrue(app.trusted("http://192.0.2.10:80/path?" + QUERY, BASE))
        self.assertTrue(app.trusted("https://PORTAL.EXAMPLE:443/path", "https://portal.example/"))
        self.assertTrue(app.trusted("http://[2001:0DB8::a]/", "http://[2001:db8::a]:80/"))
        for value in (OTHER, BASE.replace("http:", "https:"), BASE.rstrip("/") + ":8080/",
                      "http://192.0.2.10.example/", "http://a@192.0.2.10/", "/eportal/index.jsp"):
            with self.subTest(value=value):
                self.assertFalse(app.trusted(value, BASE))


class DiscoveryTests(OfflineCase):
    def test_public_redirect_resolves_absolute_portal_without_following(self):
        location = "https://192.0.2.10:8443/eportal/index.jsp?" + QUERY
        probes = ScriptedClient(((PROBE_URLS[0], app.Response(302, location=location)), *OFFLINE[1:]))
        portal_client = ScriptedClient(())
        found = app.discover_portal(client=portal_client, probe_client=probes)
        self.assertEqual(found, app.Portal("https://192.0.2.10:8443/", QUERY))
        self.assertEqual([url for url, _ in probes.calls], list(PROBE_URLS))
        self.assertFalse(portal_client.calls)

    def test_html_and_javascript_absolute_portal(self):
        cases = (
            '<meta http-equiv="refresh" content="0;url=' + INDEX.replace("&", "&amp;") + '">',
            r"""<script>location.replace('http:\/\/192.0.2.10\/eportal\/index.jsp?wlanuserip=192.0.2.20\u0026name=a%2Bb');</script>""",
            '<base href="' + BASE + '"><a href="eportal/index.jsp?' + QUERY + '">Login</a>',
            '<base href="' + BASE + '"><a href="./eportal/index.jsp?' + QUERY + '">Login</a>',
        )
        for body in cases:
            with self.subTest(body=body):
                probes = ScriptedClient(((PROBE_URLS[0], app.Response(200, body.encode())), *OFFLINE[1:]))
                self.assertEqual(app.discover_portal(probe_client=probes), app.Portal(BASE, QUERY))

    def test_relative_portal_needs_explicit_origin(self):
        relative = app.Response(302, location="/eportal/index.jsp?" + QUERY)
        exchanges = ((PROBE_URLS[0], relative), *OFFLINE[1:])
        observation = app.probe_network(ScriptedClient(exchanges))
        self.assertIsNone(observation.portal)
        self.assertTrue(observation.relative_portal)
        found = app.discover_portal(BASE, probe_client=ScriptedClient(exchanges), client=ScriptedClient(()))
        self.assertEqual(found, app.Portal(BASE, QUERY))

    def test_public_network_path_inherits_probe_scheme(self):
        location = "//192.0.2.10/eportal/index.jsp?" + QUERY
        replies = ((PROBE_URLS[0], app.Response(302, location=location)), *OFFLINE[1:])
        probes = ScriptedClient(replies)
        self.assertEqual(app.probe_network(probes).portal, app.Portal(BASE, QUERY))
        probes = ScriptedClient(replies)
        self.assertIsNone(app.probe_network(probes, "https://192.0.2.10/").portal)

    def test_rejects_missing_parameters_and_untrusted_discovery_candidates(self):
        replies = (
            (PROBE_URLS[0], app.Response(302, location=OTHER + "index.jsp?" + QUERY)),
            (PROBE_URLS[1], app.Response(200, b'<a href="/eportal/index.jsp?x=wlanuserip=example">')),
            (PROBE_URLS[2], app.Response(307, location="http://a@192.0.2.10/index.jsp?" + QUERY)),
        )
        client = ScriptedClient(((BASE, app.Response(200, b"unrecognized page")),))
        self.assertIsNone(app.discover_portal(BASE, client=client, probe_client=ScriptedClient(replies)))
        self.assertEqual(client.calls, [(BASE, None)])

    def test_manual_discovery_follows_at_most_six_same_origin_redirects(self):
        exchanges = [
            (BASE if hop == 0 else BASE + str(hop), app.Response(301, location="/" + str(hop + 1)))
            for hop in range(5)
        ]
        for terminal, expected in (
            ("/index.jsp?userip=192.0.2.20", app.Portal(BASE, "userip=192.0.2.20")),
            ("/success.jsp?userIndex=demo%2Btoken", app.Portal(BASE, user_index="demo+token")),
            (OTHER + "eportal/index.jsp?" + QUERY, None),
        ):
            with self.subTest(terminal=terminal):
                client = ScriptedClient(exchanges + [(BASE + "5", app.Response(302, location=terminal))])
                self.assertEqual(app.discover_portal(BASE, observation=app.Probes(), client=client), expected)
                self.assertEqual(len(client.calls), 6)
        client = ScriptedClient(exchanges + [
            (BASE + "5", app.Response(302, location="/last")),
            (BASE + "last", app.Response(302, location=INDEX)),
        ])
        self.assertIsNone(app.discover_portal(BASE, observation=app.Probes(), client=client))
        self.assertEqual(len(client.calls), 7)

    def test_manual_discovery_detects_redirect_loop_and_html_links(self):
        loop = ScriptedClient(((BASE, app.Response(302, location="/")),))
        self.assertIsNone(app.discover_portal(BASE, observation=app.Probes(), client=loop))
        body = ('<script>location = "/index.jsp?' + QUERY + '";</script>').encode()
        client = ScriptedClient(((BASE, app.Response(200, body)),))
        self.assertEqual(app.discover_portal(BASE, observation=app.Probes(), client=client), app.Portal(BASE, QUERY))

    def test_online_probe_signatures_and_fail_closed(self):
        cases = (
            (app.Response(200, b"Microsoft Connect Test\r\n"), None, None),
            (app.Response(200, b"captured"), app.Response(204), None),
            (OSError("example"), app.Response(200), app.Response(200, b"<title>Success</title>")),
        )
        for replies in cases:
            with self.subTest(replies=replies):
                exchanges = [(url, response) for url, response in zip(PROBE_URLS, replies) if response is not None]
                client = ScriptedClient(exchanges)
                self.assertTrue(app.probe_network(client).online)
                self.assertEqual(len(client.calls), len(exchanges))
        wrong = (app.Response(200, b"Microsoft Connect Test, fake"), app.Response(200), app.Response(503, b"Success"))
        self.assertFalse(app.probe_network(ScriptedClient(zip(PROBE_URLS, wrong))).online)

    def test_cancelled_discovery_does_not_request_network(self):
        stop = threading.Event()
        stop.set()
        client = ScriptedClient(())
        self.assertIsNone(app.discover_portal(BASE, client=client, probe_client=client, stop=stop))
        self.assertFalse(client.calls)


class PortalProtocolTests(OfflineCase):
    def test_urllib_does_not_follow_api_redirect_or_repost_credentials(self):
        class FakeTransport(urllib.request.BaseHandler):
            def __init__(self):
                self.requests = []

            def default_open(self, request):
                self.requests.append(request)
                fields = Message()
                fields["Location"] = OTHER + "capture"
                response = urllib.response.addinfourl(io.BytesIO(b""), fields, request.full_url, 307)
                response.msg = "Temporary Redirect"
                return response

        transport = FakeTransport()
        client = app.HttpClient(cookies=True)
        client.opener.add_handler(transport)
        payload = app.build_login_payload(CREDS, QUERY, {"service": [SERVICE]}, SERVICE)
        with self.assertRaises(app.UserError):
            app._portal_json(BASE, "login", payload, client)
        self.assertEqual(len(transport.requests), 1)
        sent = transport.requests[0]
        self.assertEqual(sent.full_url, ENDPOINT + "login")
        self.assertEqual(sent.get_method(), "POST")
        wire_fields = dict(urllib.parse.parse_qsl(sent.data.decode("ascii"), keep_blank_values=True))
        self.assertEqual(wire_fields, payload)
        self.assertEqual(urllib.parse.unquote(wire_fields["password"]), CREDS.password)
        with self.assertRaises(app.UserError):
            app._portal_request(client, BASE, OTHER + "other")
        self.assertEqual(len(transport.requests), 1)

    def test_page_info_sends_encoded_query_and_accepts_utf8_bom(self):
        settings = {"result": "success", "service": {SERVICE: "internal-code"}}
        client = ScriptedClient(((ENDPOINT + "pageInfo", json_response(settings)),))
        self.assertEqual(app.fetch_page_info(BASE, QUERY, client), settings)
        self.assertEqual(client.calls[0][1], {"queryString": "wlanuserip%3D192.0.2.20%26name%3Da%252Bb"})
        self.assertEqual(app.service_names(settings), [SERVICE])

    def test_service_names_accepts_lists_and_dict_keys(self):
        self.assertEqual(app.service_names({"service": [
            SERVICE, {"serviceName": "示例宽带"}, {"name": SERVICE}, {}, None, " ",
        ]}), [SERVICE, "示例宽带"])
        self.assertEqual(app.service_names({"service": '{"示例服务": 1}'}), ["示例服务"])
        self.assertEqual(app.service_names({"service": None}), [])

    def test_payload_has_all_fields_and_preencodes_utf8_and_query(self):
        payload = app.build_login_payload(CREDS, QUERY, {"service": [SERVICE]}, SERVICE)
        self.assertEqual(payload, {
            "userId": "example%2B%E7%94%A8%E6%88%B7",
            "password": "test-only%26%E5%AF%86%E7%A0%81%3Dsample",
            "service": "%E7%A4%BA%E4%BE%8B%E6%9C%8D%E5%8A%A1%20%2B%20A",
            "queryString": "wlanuserip%3D192.0.2.20%26name%3Da%252Bb",
            "operatorPwd": "",
            "operatorUserId": "",
            "validcode": "",
            "passwordEncrypt": "false",
        })
        self.assertEqual(app.build_login_payload(CREDS, QUERY, {"service": [SERVICE]})["service"], "")
        self.assertEqual(app.build_login_payload(CREDS, QUERY, {"passwordEncrypt": False})["passwordEncrypt"], "false")

    def test_rsa_captcha_sms_and_invalid_service_are_rejected(self):
        for settings, message in (
            ({"passwordEncrypt": "TRUE"}, "RSA"),
            ({"passwordEncrypt": None}, "RSA"),
            ({"validCodeUrl": "/captcha"}, "验证码"),
            ({"isCheckSmsAuth": True}, "短信"),
            ({"service": ["示例宽带"]}, "不在"),
        ):
            with self.subTest(settings=settings), self.assertRaisesRegex(ValueError, message):
                app.build_login_payload(CREDS, QUERY, settings, SERVICE)

    def test_online_info_and_gui_prefill_recognize_portal_fields(self):
        data = {"result": "success", "data": {"userId": CREDS.username, "serviceName": SERVICE}}
        client = ScriptedClient(((ENDPOINT + "getOnlineUserInfo", json_response(data)),))
        self.assertEqual(app.fetch_online_user_info(BASE, "sample+index", client), data)
        self.assertEqual(client.calls[0][1], {"userIndex": "sample+index"})
        with mock.patch.object(app, "fetch_online_user_info", return_value=data):
            details = app.portal_details(app.Portal(BASE, user_index="sample+index"))
        self.assertTrue(details.active)
        self.assertEqual((details.username, details.service), (CREDS.username, SERVICE))


class ReconnectTests(OfflineCase):
    def portal_probes(self, later=()):
        initial = ((PROBE_URLS[0], app.Response(302, location=INDEX)), *OFFLINE[1:])
        return ScriptedClient((*initial, *later))

    def test_login_success_requires_verified_public_response(self):
        client = ScriptedClient((
            (ENDPOINT + "pageInfo", json_response({"service": [SERVICE]})),
            (ENDPOINT + "login", json_response({"result": "success"})),
        ))
        later = (*OFFLINE, (PROBE_URLS[0], app.Response(200, b"Microsoft Connect Test")))
        probes = self.portal_probes(later)
        with mock.patch.object(app, "_wait", return_value=False) as wait:
            result = app.reconnect(app.Config(portal_url=BASE, service=SERVICE), lambda: CREDS,
                                   client=client, probe_client=probes)
        self.assertEqual(result.state, "automatic_login_verified")
        self.assertTrue(result.attempted)
        self.assertEqual(wait.call_args_list, [mock.call(2, None)] * 2)
        self.assertTrue(all(form is None for _, form in probes.calls))
        self.assertEqual(client.calls[1][1]["userId"], urllib.parse.quote(CREDS.username, safe=""))

    def test_failed_verification_stops_after_five_polls(self):
        client = ScriptedClient((
            (ENDPOINT + "pageInfo", json_response({})),
            (ENDPOINT + "login", json_response({"result": "success"})),
        ))
        probes = self.portal_probes(OFFLINE * 5)
        with mock.patch.object(app, "_wait", return_value=False) as wait:
            result = app.reconnect(app.Config(portal_url=BASE), lambda: CREDS, client=client, probe_client=probes)
        self.assertEqual(result.state, "login_unverified")
        self.assertEqual(wait.call_args_list, [mock.call(2, None)] * 5)
        self.assertEqual(len(probes.calls), len(app.PROBES) * 6)

    def test_online_or_unconfigured_skips_credentials_and_portal_io(self):
        get_credentials = mock.Mock(side_effect=AssertionError("Unexpected credential read"))
        client = ScriptedClient(())
        online = ScriptedClient(((PROBE_URLS[0], app.Response(200, b"Microsoft Connect Test")),))
        result = app.reconnect(app.Config(portal_url=BASE), get_credentials, client=client, probe_client=online)
        self.assertEqual(result.state, "already_online")
        result = app.reconnect(app.Config(), get_credentials, client=client, probe_client=self.portal_probes())
        self.assertEqual(result.state, "portal_required")
        get_credentials.assert_not_called()
        self.assertFalse(client.calls)

    def test_interactive_portal_does_not_submit_and_failed_reply_does_not_poll(self):
        config = app.Config(portal_url=BASE)
        client = ScriptedClient(((ENDPOINT + "pageInfo", json_response({"passwordEncrypt": True})),))
        result = app.reconnect(config, lambda: CREDS, client=client, probe_client=self.portal_probes())
        self.assertEqual(result.state, "portal_interaction_required")
        self.assertFalse(result.attempted)
        self.assertIn("RSA", result.message)
        client = ScriptedClient((
            (ENDPOINT + "pageInfo", json_response({})),
            (ENDPOINT + "login", json_response({"result": "fail", "message": CREDS.username})),
        ))
        with mock.patch.object(app, "_wait") as wait:
            result = app.reconnect(config, lambda: CREDS, client=client, probe_client=self.portal_probes())
        self.assertEqual(result.state, "login_rejected")
        self.assertNotIn(CREDS.username, result.message)
        wait.assert_not_called()

    def test_portal_session_uses_online_info_instead_of_sending_a_password(self):
        client = ScriptedClient((
            (BASE, app.Response(302, location="/success.jsp?userIndex=sample-session")),
            (ENDPOINT + "getOnlineUserInfo", json_response({"result": "success"})),
        ))
        get_credentials = mock.Mock(side_effect=AssertionError("Unexpected credential read"))
        result = app.reconnect(app.Config(portal_url=BASE), get_credentials,
                               client=client, probe_client=ScriptedClient(OFFLINE))
        self.assertEqual(result.state, "portal_already_authenticated")
        get_credentials.assert_not_called()

    def test_stop_between_page_info_and_post_prevents_submission(self):
        stop = threading.Event()
        client = ScriptedClient(())
        with mock.patch.object(app, "fetch_page_info", side_effect=lambda *args: stop.set() or {}):
            result = app.reconnect(app.Config(portal_url=BASE), lambda: CREDS, stop=stop,
                                   client=client, probe_client=self.portal_probes())
        self.assertEqual(result.state, "cancelled")
        self.assertFalse(client.calls)


class WifiAndWorkerTests(OfflineCase):
    def test_wired_mode_skips_wireless_tools(self):
        paths = self.local_paths()
        with mock.patch.object(app, "_netsh") as netsh, \
             mock.patch.object(app, "_powershell_wifi_names") as fallback, \
             mock.patch.object(app, "_guarded_reconnect", return_value=app.Result("already_online")) as reconnect, \
             mock.patch.object(app, "log_event"):
            self.assertTrue(app.wifi_connected(""))
            self.assertEqual(app.worker_cycle(paths, app.Config(), app.WorkerState(), None), 20)
        netsh.assert_not_called()
        fallback.assert_not_called()
        reconnect.assert_called_once()

    def test_netsh_parses_chinese_ssid_and_does_not_match_bssid(self):
        output = "    名称  : Wi-Fi\r\n    SSID : 示例校园 Wi-Fi\r\n    BSSID : 00:11:22:33:44:55\r\n"
        encodings = ["utf-8", "utf-16"]
        try:
            output.encode("oem")
        except (LookupError, UnicodeError):
            pass
        else:
            encodings.append("oem")
        for encoding in encodings:
            with self.subTest(encoding=encoding), \
                 mock.patch.object(app, "_netsh", return_value=SimpleNamespace(returncode=0, stdout=output.encode(encoding))), \
                 mock.patch.object(app, "_powershell_wifi_names") as fallback:
                self.assertTrue(app.wifi_connected("示例校园 Wi-Fi"))
                self.assertFalse(app.wifi_connected("00:11:22:33:44:55"))
                fallback.assert_not_called()

    def test_netsh_denial_uses_powershell_active_wireless_profiles(self):
        names = json.dumps(["示例校园 Wi-Fi"], ensure_ascii=False).encode("utf-8")
        with mock.patch.object(app, "_netsh", return_value=SimpleNamespace(returncode=1)), \
             mock.patch.object(app, "_run_hidden", return_value=SimpleNamespace(returncode=0, stdout=names)) as shell:
            self.assertTrue(app.wifi_connected("示例校园 Wi-Fi"))
            self.assertFalse(app.wifi_connected("Campus-WiFi"))
        script = shell.call_args[0][0][-1]
        for value in ("Get-NetConnectionProfile", "Get-NetAdapter", "NdisPhysicalMedium -in @(1, 9)"):
            self.assertIn(value, script)
        with mock.patch.object(app, "_netsh", side_effect=OSError), \
             mock.patch.object(app, "_run_hidden", return_value=SimpleNamespace(returncode=1)):
            self.assertIsNone(app.wifi_connected("Campus-WiFi"))

    def test_saved_profiles_and_connect_preserve_ssid_as_one_argument(self):
        output = "用户配置文件\n    所有用户配置文件 : 示例校园 Wi-Fi\n    All User Profile : Campus-WiFi\n"
        with mock.patch.object(app, "_netsh", return_value=SimpleNamespace(returncode=0, stdout=output.encode())) as netsh:
            self.assertEqual(app.list_saved_wifi_profiles(), ["示例校园 Wi-Fi", "Campus-WiFi"])
            self.assertTrue(app.connect_wifi("示例校园 Wi-Fi & A"))
        self.assertEqual(netsh.call_args_list, [
            mock.call("show", "profiles"), mock.call("connect", "name=示例校园 Wi-Fi & A"),
        ])

    def test_worker_waits_for_persistent_wifi_disconnection(self):
        paths = self.local_paths()
        config = app.Config(wifi_ssid="Campus-WiFi")
        state = app.WorkerState()
        with mock.patch.object(app, "wifi_connected", side_effect=[False, False, False, True]), \
             mock.patch.object(app.time, "monotonic", side_effect=[100, 114, 115, 115, 118, 118]), \
             mock.patch.object(app, "connect_wifi", return_value=True) as connect, \
             mock.patch.object(app, "_guarded_reconnect", return_value=app.Result("already_online")) as reconnect, \
             mock.patch.object(app, "log_event"):
            self.assertEqual(app.worker_cycle(paths, config, state, None), 3)
            self.assertEqual(app.worker_cycle(paths, config, state, None), 1)
            connect.assert_not_called()
            self.assertEqual(app.worker_cycle(paths, config, state, None), 3)
            connect.assert_called_once_with("Campus-WiFi")
            self.assertEqual(app.worker_cycle(paths, config, state, None), 20)
        reconnect.assert_called_once()
        self.assertIsNone(state.disconnected_at)

    def test_three_submitted_failures_enter_cooldown_and_skip_until_expiry(self):
        paths = self.local_paths()
        state = app.WorkerState()
        failed = app.Result("login_rejected", attempted=True)
        with mock.patch.object(app, "log_event") as log:
            state.report(paths, failed, 10)
            state.report(paths, app.Result("portal_unavailable"), 20)
            state.report(paths, failed, 30)
            self.assertEqual(state.cooldown_until, 0)
            state.report(paths, failed, 50)
            log.assert_called_with(paths, "cooldown_started")
        self.assertEqual(state.cooldown_until, 1850)
        with mock.patch.object(app.time, "monotonic", return_value=1845), \
             mock.patch.object(app, "_guarded_reconnect") as reconnect:
            self.assertEqual(app.worker_cycle(paths, app.Config(), state, None), 5)
        reconnect.assert_not_called()
        with mock.patch.object(app.time, "monotonic", return_value=1851), \
             mock.patch.object(app, "log_event"), \
             mock.patch.object(app, "_guarded_reconnect", return_value=app.Result("already_online")) as reconnect:
            self.assertEqual(app.worker_cycle(paths, app.Config(), state, None), 20)
        reconnect.assert_called_once()
        self.assertEqual(state.failures, 0)

    def test_worker_reads_config_each_iteration(self):
        paths = self.local_paths()
        state = app.WorkerState()
        with mock.patch.object(app, "worker_cycle", return_value=7) as cycle:
            self.assertEqual(app._worker_iteration(paths, state, None), 7)
            app.save_config(paths, app.Config(portal_url=BASE, wifi_ssid="Campus-WiFi"))
            self.assertEqual(app._worker_iteration(paths, state, None), 7)
        self.assertEqual([call.args[1].portal_url for call in cycle.call_args_list], ["", BASE])

    def test_stop_signal_latches_after_file_is_removed(self):
        paths = self.local_paths()
        signal = app.StopSignal(paths.stop)
        self.assertFalse(signal.wait(0))
        app._signal_stop(paths)
        self.assertTrue(signal.wait(0))
        paths.stop.unlink()
        self.assertTrue(signal.is_set())


class DataAndLifecycleTests(OfflineCase):
    def test_data_location_override_and_localappdata_default(self):
        paths = self.local_paths()
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": str(paths.root)}, clear=True):
            self.assertEqual(app.data_paths().root, paths.root / app.APP_NAME)
            with mock.patch.dict(os.environ, {"CAMPUS_KEEPALIVE_HOME": str(paths.root)}):
                self.assertEqual(app.data_paths(), paths)

    def test_config_round_trip_has_only_the_public_settings(self):
        paths = self.local_paths()
        self.assertEqual(app.load_config(paths), app.Config(check_interval=20))
        config = app.config_from_dict({
            "portal_url": INDEX, "wifi_ssid": "示例校园", "service": SERVICE, "auto_startup": True,
        })
        app.save_config(paths, config)
        self.assertEqual(app.load_config(paths), config)
        self.assertEqual(json.loads(paths.config.read_text(encoding="utf-8")), {
            "portal_url": BASE, "wifi_ssid": "示例校园", "service": SERVICE,
            "check_interval": 20, "auto_startup": True,
        })
        self.assertEqual(list(paths.root.iterdir()), [paths.config])
        for invalid in ({"check_interval": 0}, {"check_interval": True}, {"auto_startup": "false"}, []):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                app.config_from_dict(invalid)

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI is required")
    def test_real_dpapi_round_trip_and_credentials_are_not_plaintext(self):
        paths = self.local_paths()
        sample = b"\x00example payload\xff"
        encrypted = app.dpapi_protect(sample)
        self.assertNotEqual(encrypted, sample)
        self.assertEqual(app.dpapi_unprotect(encrypted), sample)
        self.assertIsNone(app.load_credentials(paths))
        app.atomic_write(paths.credentials, app.encrypt_credentials(CREDS))
        blob = paths.credentials.read_bytes()
        self.assertNotIn(CREDS.username.encode("utf-8"), blob)
        self.assertNotIn(CREDS.password.encode("utf-8"), blob)
        self.assertEqual(app.load_credentials(paths), CREDS)
        with self.assertRaises(OSError):
            app.dpapi_unprotect(b"invalid blob")

    def test_blank_password_is_retained_only_for_same_account(self):
        with mock.patch.object(app, "load_credentials", return_value=CREDS):
            self.assertEqual(app.entered_credentials(self.local_paths(), CREDS.username, ""), CREDS)
            with self.assertRaisesRegex(ValueError, "填写密码"):
                app.entered_credentials(self.local_paths(), "example-new", "")
            entered = app.entered_credentials(self.local_paths(), "example-new", "new sample")
            self.assertEqual(entered.username, "example-new")

    def test_log_redaction_and_rotation(self):
        paths = self.local_paths()
        sensitive = "{0} {1} {2} userIndex=example-index cookie=example-cookie".format(
            CREDS.username, CREDS.password, INDEX
        )
        with mock.patch.object(app, "named_mutex", return_value=contextlib.nullcontext(True)), \
             mock.patch.object(app, "LOG_LIMIT", 800):
            app.log_event(paths, sensitive)
            self.assertFalse(paths.log.exists())
            original = (b" " * 800) + b"\n"
            paths.log.write_bytes(original)
            app.log_event(paths, "worker_error", RuntimeError(sensitive))
        self.assertEqual(paths.previous_log.read_bytes(), original)
        result = paths.log.read_text(encoding="utf-8")
        self.assertEqual(set(json.loads(result)), {"time", "event", "error_type"})
        self.assertEqual(json.loads(result)["error_type"], "RuntimeError")
        for forbidden in (CREDS.username, CREDS.password, QUERY, BASE, "example-index", "example-cookie"):
            self.assertNotIn(forbidden, result)

    @unittest.skipUnless(os.name == "nt", "Windows named mutex is required")
    def test_real_mutex_blocks_another_thread_then_can_be_reacquired(self):
        name = app.MUTEX_NAME + ".Test." + str(os.getpid())
        ownership = []

        def attempt():
            with app.named_mutex(name) as acquired:
                ownership.append(acquired)

        with app.named_mutex(name) as acquired:
            self.assertTrue(acquired)
            contender = threading.Thread(target=attempt)
            contender.start()
            contender.join(2)
        self.assertEqual(ownership, [False])
        attempt()
        self.assertEqual(ownership, [False, True])

    def test_source_and_frozen_commands(self):
        with mock.patch.object(app.sys, "frozen", False, create=True), \
             mock.patch.object(app, "pythonw", return_value="pythonw.exe"):
            self.assertEqual(app.worker_command(), ["pythonw.exe", str(REPO_ROOT / "campus_keepalive.py"), "--worker"])
        fake_exe = str(REPO_ROOT / "Install Folder" / "CampusNetKeepAlive.exe")
        with mock.patch.object(app.sys, "frozen", True, create=True), \
             mock.patch.object(app.sys, "executable", fake_exe), \
             mock.patch.object(app.subprocess, "Popen") as launch:
            self.assertEqual(app.worker_command(), [fake_exe, "--worker"])
            app.spawn_worker()
        self.assertEqual(launch.call_args.args[0], [fake_exe, "--worker"])
        self.assertEqual(launch.call_args.kwargs["env"]["PYINSTALLER_RESET_ENVIRONMENT"], "1")
        self.assertEqual(launch.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_save_stops_old_worker_then_saves_and_restarts_with_new_credentials(self):
        paths = self.local_paths()
        config = app.Config(portal_url=BASE, auto_startup=True)
        actions = []

        def wait_exit():
            self.assertTrue(paths.stop.exists())
            self.assertFalse(paths.config.exists())
            actions.append("exit")
            return True

        def startup(enabled):
            self.assertTrue(enabled)
            self.assertEqual(app.load_config(paths), config)
            self.assertEqual(paths.credentials.read_bytes(), b"sample ciphertext")
            actions.append("startup")

        def spawn():
            self.assertFalse(paths.stop.exists())
            actions.append("spawn")

        with mock.patch.object(app, "named_mutex", return_value=contextlib.nullcontext(True)), \
             mock.patch.object(app, "_wait_worker_exit", side_effect=wait_exit), \
             mock.patch.object(app, "encrypt_credentials", return_value=b"sample ciphertext") as encrypt, \
             mock.patch.object(app, "set_startup", side_effect=startup), \
             mock.patch.object(app, "spawn_worker", side_effect=spawn):
            app.save_and_enable(paths, config, CREDS.username, CREDS.password)
        self.assertEqual(actions, ["exit", "startup", "spawn"])
        encrypt.assert_called_once_with(CREDS)

    def test_stop_clears_startup_and_preserves_encrypted_file(self):
        paths = self.local_paths()
        app.save_config(paths, app.Config(portal_url=BASE, auto_startup=True))
        paths.credentials.write_bytes(b"sample ciphertext")
        with mock.patch.object(app, "named_mutex", return_value=contextlib.nullcontext(True)), \
             mock.patch.object(app, "set_startup") as update, \
             mock.patch.object(app, "_wait_worker_exit", return_value=True):
            self.assertTrue(app.disable_worker(paths))
        self.assertTrue(paths.stop.exists())
        self.assertFalse(app.load_config(paths).auto_startup)
        self.assertEqual(paths.credentials.read_bytes(), b"sample ciphertext")
        update.assert_called_once_with(False)


class CLITests(OfflineCase):
    def setUp(self):
        super().setUp()
        self.paths = self.local_paths()
        windows_os = mock.Mock(wraps=os)
        windows_os.name = "nt"
        for patch in (
            mock.patch.object(app, "os", windows_os),
            mock.patch.object(app, "data_paths", return_value=self.paths),
            mock.patch.object(app, "notify"),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def test_no_arguments_opens_setup_and_worker_flag_dispatches(self):
        with mock.patch.object(app, "setup") as setup, mock.patch.object(app, "worker") as worker:
            self.assertEqual(app.main([]), 0)
            self.assertEqual(app.main(["--worker"]), 0)
        setup.assert_called_once_with(self.paths)
        worker.assert_called_once_with(self.paths)

    def test_conflicting_flags_are_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            app.main(["--worker", "--check"])
        self.assertEqual(error.exception.code, 2)

    def test_immediate_login_and_stop_show_results(self):
        with mock.patch.object(app, "login_now", side_effect=[
            app.Result("already_online"), app.Result("login_rejected"),
        ]) as login, mock.patch.object(app, "disable_worker", return_value=True) as stop:
            self.assertEqual(app.main(["--login-now"]), 0)
            self.assertEqual(app.main(["--login-now"]), 1)
            self.assertEqual(app.main(["--stop"]), 0)
        self.assertEqual(login.call_args_list, [mock.call(self.paths)] * 2)
        stop.assert_called_once_with(self.paths)
        self.assertEqual([call.kwargs["warning"] for call in app.notify.call_args_list], [False, True, False])

    def test_check_outputs_redacted_json_and_current_status(self):
        app.save_config(self.paths, app.Config(portal_url=BASE))
        output = io.StringIO()
        with mock.patch.object(app, "load_credentials", return_value=CREDS), \
             mock.patch.object(app, "worker_is_running", return_value=True), \
             mock.patch.object(app, "startup_is_registered", return_value=False), \
             mock.patch.object(app, "probe_network", return_value=app.Probes(True)), \
             contextlib.redirect_stdout(output):
            self.assertEqual(app.main(["--check"]), 0)
        value = json.loads(output.getvalue())
        self.assertTrue(value["worker_running"])
        self.assertTrue(value["online"])
        self.assertEqual(value["credentials"], "available")
        self.assertEqual(value["config"]["portal_url"], BASE)
        self.assertEqual(value["log_path"], str(self.paths.log))
        self.assertNotIn(CREDS.username, output.getvalue())
        self.assertNotIn(CREDS.password, output.getvalue())

    def test_discover_masks_query_and_user_index(self):
        for portal, state, code in (
            (app.Portal(BASE, query=QUERY), "login", 0),
            (app.Portal(BASE, user_index="sample-session"), "authenticated", 0),
            (None, None, 1),
        ):
            with self.subTest(state=state):
                output = io.StringIO()
                with mock.patch.object(app, "_lookup_portal", return_value=(portal, "")), contextlib.redirect_stdout(output):
                    self.assertEqual(app.main(["--discover"]), code)
                value = json.loads(output.getvalue())
                self.assertIs(value["detected"], portal is not None)
                self.assertEqual(value["portal_state"], state)
                self.assertNotIn(QUERY, output.getvalue())
                self.assertNotIn("sample-session", output.getvalue())


class LauncherFilesTests(OfflineCase):
    def test_batch_files_use_utf8_without_bom_and_crlf(self):
        names = (
            "设置校园网自动重连.cmd", "一键立即重连.cmd", "停用校园网自动重连.cmd", "查看状态.cmd",
        )
        for name in names:
            with self.subTest(name=name):
                data = (REPO_ROOT / name).read_bytes()
                self.assertTrue(data.decode("utf-8").startswith("@echo off\r\n"))
                self.assertNotIn(b"\n", data.replace(b"\r\n", b""))
        self.assertIn("*.cmd -text", (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
