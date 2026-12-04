// The signature base of RFC 9421, checked against the examples of the RFC,
// and the `ml-dsa-87` algorithm, checked against the conformance vector of
// https://c2sp.org/httpsig-pq@v1.0.1.
//
// The examples of the RFC are signed with RSA, ECDSA, HMAC-SHA-256 and
// Ed25519, which this package does not implement. What is compared is the
// signature base: the text that gets signed.

import 'dart:convert';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:http_pq/http_pq.dart';
import 'package:http_pq/src/internal/base64.dart';
import 'package:http_pq/src/internal/digest.dart';
import 'package:http_pq/src/internal/signature.dart';
import 'package:http_pq/src/internal/structured_fields.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';
import 'support/hex.dart';
import 'vectors/httpsig_ml_dsa_87_vector.dart';

const _requestDigest =
    'sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7'
    'BNNyealdVLvRwEmTHWXvJwew==:';

const _responseDigest =
    'sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69w'
    'WdXymyU0rjJuahq4l5aGgfLQ==:';

const _busyDigest =
    'sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsT'
    'bARtY2PTBOzq24uJFpHsMuAg==:';

/// The message "test-request" of RFC 9421, Appendix B.2.
final PqRequest testRequest = PqRequest(
  'POST',
  Uri.parse('https://example.com/foo?param=Value&Pet=dog'),
  headers: {
    'Host': 'example.com',
    'Date': 'Tue, 20 Apr 2021 02:07:55 GMT',
    'Content-Type': 'application/json',
    'Content-Digest': _requestDigest,
    'Content-Length': '18',
  },
  body: utf8Bytes('{"hello": "world"}'),
);

/// The message "test-response" of RFC 9421, Appendix B.2.
final PqResponse testResponse = PqResponse(
  200,
  headers: {
    'Date': 'Tue, 20 Apr 2021 02:07:56 GMT',
    'Content-Type': 'application/json',
    'Content-Digest': _responseDigest,
    'Content-Length': '23',
  },
  body: utf8Bytes('{"message": "good dog"}'),
);

/// The response of RFC 9421, section 2.4.
final PqResponse busyResponse = PqResponse(
  503,
  headers: {
    'Date': 'Tue, 20 Apr 2021 02:07:56 GMT',
    'Content-Type': 'application/json',
    'Content-Length': '62',
    'Content-Digest': _busyDigest,
  },
  body: utf8Bytes(
    '{"busy": true, "message": "Your call is very important to us"}',
  ),
);

/// The signature base for the single member of the `Signature-Input`
/// field value [signatureInput].
String? baseOf(
  String signatureInput, {
  PqRequest? request,
  PqResponse? response,
}) => createSignatureBase(
  parseSfDictionary(signatureInput)!.values.single as SfInnerList,
  request: request ?? testRequest,
  response: response,
);

void main() {
  group('RFC 9421 examples', () {
    test('the messages carry the digest of their content', () {
      expect(contentDigestOf(testRequest.body), _requestDigest);
      expect(contentDigestOf(testResponse.body), _responseDigest);
      expect(contentDigestOf(busyResponse.body), _busyDigest);
    });

    test('section 2.5, figure 1', () {
      expect(
        baseOf(
          'sig1=("@method" "@authority" "@path" "content-digest" '
          '"content-length" "content-type");created=1618884473'
          ';keyid="test-key-rsa-pss"',
        ),
        '"@method": POST\n'
        '"@authority": example.com\n'
        '"@path": /foo\n'
        '"content-digest": $_requestDigest\n'
        '"content-length": 18\n'
        '"content-type": application/json\n'
        '"@signature-params": ("@method" "@authority" "@path" '
        '"content-digest" "content-length" "content-type")'
        ';created=1618884473;keyid="test-key-rsa-pss"',
      );
    });

    test('appendix B.2.1, minimal signature', () {
      expect(
        baseOf(
          'sig-b21=();created=1618884473;keyid="test-key-rsa-pss"'
          ';nonce="b3k2pp5k7z-50gnwp.yemd"',
        ),
        '"@signature-params": ();created=1618884473;keyid="test-key-rsa-pss"'
        ';nonce="b3k2pp5k7z-50gnwp.yemd"',
      );
    });

    test('appendix B.2.2 uses @query-param, which is not supported', () {
      expect(
        baseOf(
          'sig-b22=("@authority" "content-digest" "@query-param";name="Pet")'
          ';created=1618884473;keyid="test-key-rsa-pss";tag="header-example"',
        ),
        isNull,
      );
    });

    test('appendix B.2.3, full coverage', () {
      expect(
        baseOf(
          'sig-b23=("date" "@method" "@path" "@query" "@authority" '
          '"content-type" "content-digest" "content-length")'
          ';created=1618884473;keyid="test-key-rsa-pss"',
        ),
        '"date": Tue, 20 Apr 2021 02:07:55 GMT\n'
        '"@method": POST\n'
        '"@path": /foo\n'
        '"@query": ?param=Value&Pet=dog\n'
        '"@authority": example.com\n'
        '"content-type": application/json\n'
        '"content-digest": $_requestDigest\n'
        '"content-length": 18\n'
        '"@signature-params": ("date" "@method" "@path" "@query" '
        '"@authority" "content-type" "content-digest" "content-length")'
        ';created=1618884473;keyid="test-key-rsa-pss"',
      );
    });

    test('appendix B.2.4, a response', () {
      expect(
        baseOf(
          'sig-b24=("@status" "content-type" "content-digest" '
          '"content-length");created=1618884473;keyid="test-key-ecc-p256"',
          response: testResponse,
        ),
        '"@status": 200\n'
        '"content-type": application/json\n'
        '"content-digest": $_responseDigest\n'
        '"content-length": 23\n'
        '"@signature-params": ("@status" "content-type" "content-digest" '
        '"content-length");created=1618884473;keyid="test-key-ecc-p256"',
      );
    });

    test('appendix B.2.5', () {
      expect(
        baseOf(
          'sig-b25=("date" "@authority" "content-type")'
          ';created=1618884473;keyid="test-shared-secret"',
        ),
        '"date": Tue, 20 Apr 2021 02:07:55 GMT\n'
        '"@authority": example.com\n'
        '"content-type": application/json\n'
        '"@signature-params": ("date" "@authority" "content-type")'
        ';created=1618884473;keyid="test-shared-secret"',
      );
    });

    test('appendix B.2.6', () {
      expect(
        baseOf(
          'sig-b26=("date" "@method" "@path" "@authority" "content-type" '
          '"content-length");created=1618884473;keyid="test-key-ed25519"',
        ),
        '"date": Tue, 20 Apr 2021 02:07:55 GMT\n'
        '"@method": POST\n'
        '"@path": /foo\n'
        '"@authority": example.com\n'
        '"content-type": application/json\n'
        '"content-length": 18\n'
        '"@signature-params": ("date" "@method" "@path" "@authority" '
        '"content-type" "content-length");created=1618884473'
        ';keyid="test-key-ed25519"',
      );
    });

    test('section 2.4, request components in a response', () {
      expect(
        baseOf(
          'reqres=("@status" "content-digest" "content-type" '
          '"@authority";req "@method";req "@path";req "content-digest";req)'
          ';created=1618884479;keyid="test-key-ecc-p256"',
          response: busyResponse,
        ),
        '"@status": 503\n'
        '"content-digest": $_busyDigest\n'
        '"content-type": application/json\n'
        '"@authority";req: example.com\n'
        '"@method";req: POST\n'
        '"@path";req: /foo\n'
        '"content-digest";req: $_requestDigest\n'
        '"@signature-params": ("@status" "content-digest" "content-type" '
        '"@authority";req "@method";req "@path";req "content-digest";req)'
        ';created=1618884479;keyid="test-key-ecc-p256"',
      );
      expect(
        baseOf(
          'reqres=("@status" "content-digest" "content-type" '
          '"@authority";req "@method";req "@path";req "@query";req '
          '"content-digest";req "content-type";req "content-length";req)'
          ';created=1618884479;keyid="test-key-ecc-p256"',
          response: busyResponse,
        ),
        '"@status": 503\n'
        '"content-digest": $_busyDigest\n'
        '"content-type": application/json\n'
        '"@authority";req: example.com\n'
        '"@method";req: POST\n'
        '"@path";req: /foo\n'
        '"@query";req: ?param=Value&Pet=dog\n'
        '"content-digest";req: $_requestDigest\n'
        '"content-type";req: application/json\n'
        '"content-length";req: 18\n'
        '"@signature-params": ("@status" "content-digest" "content-type" '
        '"@authority";req "@method";req "@path";req "@query";req '
        '"content-digest";req "content-type";req "content-length";req)'
        ';created=1618884479;keyid="test-key-ecc-p256"',
      );
    });

    test('section 2.1.2, members of a Dictionary field', () {
      final request = PqRequest(
        'GET',
        Uri.parse('https://example.com/'),
        headers: {'Example-Dict': ' a=1, b=2;x=1;y=2, c=(a   b    c), d'},
      );
      String? line(String key) => baseOf(
        'sig=("example-dict";key="$key")',
        request: request,
      )?.split('\n').first;
      expect(line('a'), '"example-dict";key="a": 1');
      expect(line('d'), '"example-dict";key="d": ?1');
      expect(line('b'), '"example-dict";key="b": 2;x=1;y=2');
      expect(line('c'), '"example-dict";key="c": (a b c)');
      // A member that is absent is an error.
      expect(line('e'), isNull);
    });

    test('section 2.2, derived components', () {
      // Sections 2.2.2, 2.2.3, 2.2.4, 2.2.5, 2.2.6 and 2.2.7.
      final request = PqRequest(
        'POST',
        Uri.parse('https://www.example.com/path?param=value'),
      );
      String? value(String name) =>
          baseOf('sig=("$name")', request: request)?.split('\n').first;
      expect(
        value('@target-uri'),
        '"@target-uri": https://www.example.com/path?param=value',
      );
      expect(value('@authority'), '"@authority": www.example.com');
      expect(value('@scheme'), '"@scheme": https');
      expect(value('@request-target'), '"@request-target": /path?param=value');
      expect(value('@path'), '"@path": /path');
      expect(value('@query'), '"@query": ?param=value');
      expect(value('@method'), '"@method": POST');
    });
  });

  group('createSignatureBase', () {
    test('an empty path is "/" and an absent query is "?"', () {
      final request = PqRequest('GET', Uri.parse('https://Example.COM:443'));
      expect(
        baseOf(
          's=("@path" "@query" "@target-uri" "@authority")',
          request: request,
        ),
        '"@path": /\n'
        '"@query": ?\n'
        '"@target-uri": https://example.com/\n'
        '"@authority": example.com\n'
        '"@signature-params": ("@path" "@query" "@target-uri" "@authority")',
      );
      expect(targetUriOf(Uri.parse('http://h:8080/a?')), 'http://h:8080/a?');
      expect(targetUriOf(Uri.parse('http://h:80/a#frag')), 'http://h/a');
      expect(
        targetUriOf(Uri.parse('https://h/a%2fb?x=%41')),
        'https://h/a%2Fb?x=A',
      );
    });

    test('refuses what the RFC calls an error', () {
      final cases = {
        'unknown derived component': '("@unknown")',
        'query parameters': '("@query-param";name="param")',
        'a field that is absent': '("x-absent")',
        'an uppercase field name': '("Date")',
        'an empty name': '("")',
        'a name that is no field name': '("da te")',
        'a repeated component': '("date" "date")',
        'a repeated component with parameters':
            '("content-digest";key="sha-512" "content-digest";key="sha-512")',
        'the sf parameter': '("content-digest";sf)',
        'the bs parameter': '("date";bs)',
        'the tr parameter': '("date";tr)',
        'an unknown parameter': '("date";x)',
        'req on a request': '("@method";req)',
        'req set to false': '("date";req=?0)',
        '@status on a request': '("@status")',
        'key on a derived component': '("@method";key="a")',
        'key that is not a string': '("content-digest";key=sha-512)',
        'key on a field that is no dictionary': '("date";key="a")',
        'a component that is no string': '(date)',
        'an inner list item of another type': '(1)',
      };
      cases.forEach((name, list) {
        expect(baseOf('s=$list'), isNull, reason: name);
      });
    });

    test('refuses components that do not apply to a response', () {
      final cases = {
        '@method of a response': '("@method")',
        '@target-uri of a response': '("@target-uri")',
        '@status of the request': '("@status";req)',
        'req set to a string': '("@method";req="yes")',
        'a response field that is absent': '("host")',
      };
      cases.forEach((name, list) {
        expect(baseOf('s=$list', response: testResponse), isNull, reason: name);
      });
      expect(baseOf('s=("@status")', response: PqResponse(99)), isNull);
      expect(baseOf('s=("@status")', response: PqResponse(1000)), isNull);
    });

    test('refuses values that are not ASCII or hold a line break', () {
      PqRequest request(String value, [String path = '/']) => PqRequest(
        'GET',
        Uri.parse('https://example.com$path'),
        headers: {'x-a': value},
      );
      expect(baseOf('s=("x-a")', request: request('ok')), isNotNull);
      expect(baseOf('s=("x-a")', request: request('caf\u00e9')), isNull);
      expect(baseOf('s=("x-a")', request: request('a\nb')), isNull);
      expect(baseOf('s=("x-a")', request: request('a\rb')), isNull);
      expect(
        createSignatureBase(
          const SfInnerList([], {'keyid': SfString('ok')}),
          request: request('ok'),
        ),
        '"@signature-params": ();keyid="ok"',
      );
    });

    test('the same component is the same in any parameter order', () {
      final a = parseSfItem('"signature-input";req;key="pq"')!;
      final b = parseSfItem('"signature-input";key="pq";req')!;
      expect(sameComponent(a, b), isTrue);
      expect(sameComponent(a, requestSignatureInputComponent('pq')), isTrue);
      expect(
        sameComponent(a, requestSignatureInputComponent('other')),
        isFalse,
      );
      expect(sameComponent(a, requestComponent('signature-input')), isFalse);
      expect(sameComponent(component('a'), component('b')), isFalse);
      expect(
        sameComponent(component('a'), const SfItem(SfToken('a'))),
        isFalse,
      );
      expect(covers([a, component('date')], component('date')), isTrue);
      expect(covers([a], component('date')), isFalse);
    });
  });

  group('ml-dsa-87, the conformance vector of c2sp.org/httpsig-pq', () {
    final vector = jsonDecode(httpsigMlDsa87VectorJson) as Map<String, Object?>;
    final seed = hexDecode(vector['private_key_seed_hex']! as String);
    final publicKey = base64DecodeLenient(
      vector['public_key_base64']! as String,
    )!;
    final base = base64DecodeLenient(
      vector['signature_base_base64']! as String,
    )!;
    final signature = base64DecodeLenient(
      vector['deterministic_signature_base64']! as String,
    )!;
    final signatureInput = (vector['serialized_signature_input']! as String)
        .substring('Signature-Input: '.length);
    // The message of the vector, as its signature base describes it.
    final request = PqRequest(
      'GET',
      Uri.parse('https://example.com/foo?param=Value&Pet=dog'),
      headers: {'host': 'example.com', 'date': 'Mon, 06 Jul 2026 20:00:00 GMT'},
    );

    test('has the key and signature lengths the specification gives', () {
      expect(seed, hasLength(PqSigningKey.seedLength));
      expect(seed, hasLength(32));
      expect(publicKey, hasLength(PqSigningKey.publicKeyLength));
      expect(publicKey, hasLength(2592));
      expect(signature, hasLength(signatureLength));
      expect(signature, hasLength(4627));
      expect(base, hasLength(vector['signature_base_length']));
    });

    test('the seed determines the public key', () {
      expect(PqSigningKey.fromSeed(seed).publicKey, publicKey);
      expect(PqSigningKey.fromSeed(seed).seed, seed);
    });

    test('the signature base is the one of the vector', () {
      expect(baseOf(signatureInput, request: request), ascii.decode(base));
    });

    test('deterministic signing gives the signature of the vector', () {
      final keyPair = MlDsa87.keyPairFromSeed(seed);
      expect(
        MlDsa87.sign(keyPair.privateKey, base, deterministic: true),
        signature,
      );
    });

    test('the signature of the vector verifies', () {
      expect(MlDsa87.verify(publicKey, base, signature), isTrue);
      final damaged = Uint8List.fromList(base)..[0] ^= 1;
      expect(MlDsa87.verify(publicKey, damaged, signature), isFalse);
      // A context string other than the empty one must not verify.
      expect(
        MlDsa87.verify(publicKey, base, signature, context: utf8Bytes('x')),
        isFalse,
      );
    });

    test('a hedged signature of this package verifies as the vector does', () {
      final key = PqSigningKey.fromSeed(seed);
      final list = parseSfDictionary(signatureInput)!['sig1']! as SfInnerList;
      final (input, value) = signMessage(list, key, request: request);
      expect(input, 'pq=${signatureInput.substring('sig1='.length)}');
      final own = (parseSfDictionary(value)!['pq']! as SfItem).value as SfBytes;
      expect(own.value, hasLength(4627));
      // Hedged signing: not the deterministic signature.
      expect(own.value, isNot(signature));
      expect(MlDsa87.verify(publicKey, base, own.value), isTrue);
    });
  });

  group('signMessage', () {
    test('refuses a message that cannot be signed', () {
      expect(
        () => signMessage(
          SfInnerList([component('x-absent')]),
          clientKey,
          request: testRequest,
        ),
        throwsArgumentError,
      );
    });
  });

  group('parseSignature', () {
    test('reads the parameters of the tagged signature', () {
      final wire = newClient().protect(jsonRequest()).request;
      final parsed = parseSignature(wire.headers);
      final created = testTime.millisecondsSinceEpoch ~/ 1000;
      expect(parsed.label, 'pq');
      expect(parsed.created, created);
      expect(parsed.expires, created + 60);
      expect(parsed.keyId, 'client-1');
      expect(parsed.nonce, hasLength(22));
      expect(parsed.signature, hasLength(signatureLength));
      expect(parsed.coveredFields, [
        'content-digest',
        'content-type',
        'x-trace',
      ]);
      expect(parsed.covered, hasLength(5));
    });

    test('covered fields leave out components with parameters', () {
      final parsed = parseSignature({
        'signature-input':
            'a=("@method" "x-a" "x-b";key="k" "x-c";req token)'
            ';created=1;expires=2;keyid="k";tag="http_pq/0.1"',
        'signature': 'a=:AAAA:',
      });
      expect(parsed.coveredFields, ['x-a']);
      expect(parsed.nonce, isNull);
      expect(parsed.label, 'a');
    });
  });

  group('requireTimeWindow', () {
    ParsedSignature signature(int created, int expires) => parseSignature({
      'signature-input':
          'a=();created=$created;expires=$expires;keyid="k";tag="http_pq/0.1"',
      'signature': 'a=:AAAA:',
    });
    void check(int created, int expires, {int now = 1000, int? max}) =>
        requireTimeWindow(
          signature(created, expires),
          now: now,
          clockSkew: const Duration(seconds: 10),
          maxValidity: max == null ? null : Duration(seconds: max),
        );

    test('accepts a signature inside its window', () {
      check(1000, 1060);
      check(1010, 1060);
      check(900, 991);
      check(0, 1099511627776);
      check(1000, 1060, max: 60);
      // Negative times are Integers too.
      check(-5, 995);
    });

    test('rejects a signature outside its window', () {
      final outside = rejectsWith(PqFailure.outsideTimeWindow);
      expect(() => check(1011, 1060), outside);
      expect(() => check(900, 990), outside);
      expect(() => check(1000, 1000), outside);
      expect(() => check(1000, 999), outside);
      expect(() => check(1000, 1061, max: 60), outside);
      expect(() => check(-999999999999999, 999999999999999, max: 60), outside);
    });
  });
}
