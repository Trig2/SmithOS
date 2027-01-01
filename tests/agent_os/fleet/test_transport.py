import ssl
import unittest

from agent_os_fleet.transport import HTTPSJSONTransport, EnrollmentTransportError


class FakeResponse:
    def __init__(self, status=200, body=b'{"ok":true}', headers=None):
        self.status=status
        self.body=body
        self.headers={"Content-Type":"application/json","Content-Length":str(len(body))}
        self.headers.update(headers or {})
    def getheader(self,name,default=None):
        return self.headers.get(name,default)
    def read(self,limit):
        return self.body[:limit]


class FakeConnection:
    def __init__(self, response):
        self.response=response
        self.request_args=None
        self.closed=False
    def request(self,*args,**kwargs):
        self.request_args=(args,kwargs)
    def getresponse(self):
        return self.response
    def close(self):
        self.closed=True


class HTTPSJSONTransportTests(unittest.TestCase):
    def setUp(self):
        self.connections=[]
        def factory(host,port,**kwargs):
            conn=FakeConnection(FakeResponse())
            self.connections.append((conn,host,port,kwargs))
            return conn
        self.transport=HTTPSJSONTransport(
            "https://enrollment.example",connection_factory=factory
        )

    def test_posts_json_to_fixed_https_origin(self):
        result=self.transport.post("/fleet/v1/enrollment/challenge",{"platform":"smithos-linux"})
        self.assertEqual(result,{"ok":True})
        conn,host,port,kwargs=self.connections[0]
        self.assertEqual((host,port),("enrollment.example",443))
        self.assertEqual(conn.request_args[0],("POST","/fleet/v1/enrollment/challenge"))
        self.assertEqual(conn.request_args[1]["headers"]["Content-Type"],"application/json")
        self.assertTrue(conn.closed)
        self.assertEqual(kwargs["context"].verify_mode,ssl.CERT_REQUIRED)
        self.assertTrue(kwargs["context"].check_hostname)

    def test_rejects_non_https_or_credentialed_origins(self):
        for origin in ("http://enrollment.example","https://user:pass@enrollment.example",
                       "https://enrollment.example/path","https://enrollment.example/?x=1"):
            with self.subTest(origin=origin),self.assertRaises(ValueError):
                HTTPSJSONTransport(origin)

    def test_rejects_path_traversal_and_absolute_urls(self):
        for path in ("//attacker.example/path","/../admin","/fleet/%2e%2e/admin",
                     "/fleet?x=1","https://attacker.example/"):
            with self.subTest(path=path),self.assertRaises(ValueError):
                self.transport.post(path,{})

    def test_rejects_duplicate_json_keys(self):
        self.connections.clear()
        self.transport.connection_factory=lambda *args,**kwargs: FakeConnection(
            FakeResponse(body=b'{"ok":true,"ok":false}')
        )
        with self.assertRaises(EnrollmentTransportError):
            self.transport.post("/fleet/v1/enrollment/complete",{"proof":"x"})

    def test_rejects_redirects_and_non_json_responses(self):
        for status,headers in ((302,{"Location":"https://attacker.example"}),
                               (200,{"Content-Type":"text/html"})):
            self.transport.connection_factory=lambda *args,**kwargs: FakeConnection(
                FakeResponse(status=status,headers=headers)
            )
            with self.subTest(status=status),self.assertRaises(EnrollmentTransportError):
                self.transport.post("/fleet/v1/enrollment/complete",{"proof":"x"})

    def test_rejects_oversized_response(self):
        self.transport.connection_factory=lambda *args,**kwargs: FakeConnection(
            FakeResponse(body=b'{"x":"' + b"a"*40000 + b'"}')
        )
        with self.assertRaises(EnrollmentTransportError):
            self.transport.post("/fleet/v1/enrollment/complete",{"proof":"x"})


if __name__=="__main__":
    unittest.main()
