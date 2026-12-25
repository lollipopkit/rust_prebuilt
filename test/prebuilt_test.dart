import 'dart:convert';
import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';
import 'package:test/test.dart';

import 'prebuilt.dart';

BuildInput _makeInput({
  required Directory packageRoot,
  required Directory outDir,
  required Directory outDirShared,
  OS targetOS = OS.macOS,
  Architecture targetArch = Architecture.arm64,
  LinkModePreference linkModePreference = LinkModePreference.dynamic,
  int macosMajor = 13,
  int iosMajor = 15,
  int androidApi = 24,
  IOSSdk iosSdk = IOSSdk.iPhoneOS,
  Map<String, Object?> userDefines = const <String, Object?>{},
}) {
  final builder = BuildInputBuilder()
    ..setupShared(
      packageName: 'demo_pkg',
      packageRoot: packageRoot.uri,
      outputFile: File('${outDir.path}/output.json').uri,
      outputDirectoryShared: outDirShared.uri,
      userDefines: userDefines.isEmpty
          ? null
          : PackageUserDefines(
              workspacePubspec: PackageUserDefinesSource(
                defines: userDefines,
                basePath: packageRoot.uri,
              ),
            ),
    )
    ..config.setupBuild(linkingEnabled: true)
    ..addExtension(
      CodeAssetExtension(
        targetOS: targetOS,
        targetArchitecture: targetArch,
        linkModePreference: linkModePreference,
        macOS: targetOS == OS.macOS
            ? MacOSCodeConfig(deploymentVersion: AppleVersion(macosMajor))
            : null,
        iOS: targetOS == OS.iOS
            ? IOSCodeConfig(
                targetSdk: iosSdk,
                deploymentVersion: AppleVersion(iosMajor),
              )
            : null,
        android: targetOS == OS.android
            ? AndroidCodeConfig(targetNdkApi: androidApi)
            : null,
      ),
    );
  return builder.build();
}

Directory _createSamplePackage(Directory root) {
  final rustSrc = Directory('${root.path}/rust/src')
    ..createSync(recursive: true);
  File(
    '${root.path}/rust/Cargo.toml',
  ).writeAsStringSync('[package]\nname = "demo-ffi"\n');
  File('${root.path}/rust/Cargo.lock').writeAsStringSync('# lock\n');
  File(
    '${rustSrc.path}/lib.rs',
  ).writeAsStringSync('pub fn answer() -> u32 { 42 }\n');
  // Excluded dirs/files including submodule/worktree `.git` file
  Directory('${root.path}/rust/target/release').createSync(recursive: true);
  File(
    '${root.path}/rust/target/release/ignored.so',
  ).writeAsBytesSync(<int>[1, 2, 3]);
  Directory('${root.path}/rust/tests').createSync(recursive: true);
  File('${root.path}/rust/tests/t.rs').writeAsStringSync('// test\n');
  File('${root.path}/rust/.DS_Store').writeAsBytesSync(<int>[0]);
  File(
    '${root.path}/rust/.git',
  ).writeAsStringSync('gitdir: /host/only/.git/modules/sub\n');
  return root;
}

void main() {
  test('BLAKE3 matches official vectors including multi-chunk', () {
    const vectors = <(int, String)>[
      (0, 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'),
      (1, '2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213'),
      (64, '4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98'),
      (1024, '42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7'),
      (1025, 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444'),
      (2048, 'e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a'),
      (4096, '015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969'),
      (
        102400,
        'bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085',
      ),
    ];
    for (final (len, expected) in vectors) {
      final bytes = List<int>.generate(len, (i) => i % 251);
      expect(blake3Hex(bytes), equals(expected), reason: 'len=$len');
    }
  });

  test('computeInputsBlake3 matches Python prebuilt.py bit-for-bit', () {
    final pyPath = Platform.environment['PREBUILT_PY_PATH'];
    final pyExe = Platform.environment['PYTHON_EXECUTABLE'] ?? 'python3';
    if (pyPath == null || pyPath.isEmpty) {
      fail('PREBUILT_PY_PATH env var must be set by run_dart_tests.py');
    }
    final temp = Directory.systemTemp.createTempSync('rust_prebuilt_xhash_');
    addTearDown(() => temp.deleteSync(recursive: true));
    _createSamplePackage(temp);

    // Hyphenated crate name, empty libName fallback, and untrimmed features
    const config = PrebuiltRustConfig(
      baseUrl: 'https://example.invalid/prebuilt/',
      crateName: 'demo-ffi',
      libName: '',
      assetName: 'src/ffi.dart',
      features: <String>[' zeta ', '', 'alpha'],
    );
    final dartResult = computeInputsBlake3(temp, config);
    expect(dartResult, isNotNull);
    // Directories include `rust/` and `rust/src/` with trailing slash
    expect(dartResult!.directories.length, equals(2));
    expect(
      dartResult.directories.every((u) => u.path.endsWith('/')),
      isTrue,
    );

    final py = Process.runSync(pyExe, <String>[
      pyPath,
      'compute-hash',
      '--package-root',
      temp.path,
      '--crate-name',
      'demo-ffi',
      '--features',
      'alpha,zeta',
    ]);
    expect(py.exitCode, equals(0), reason: '${py.stderr}');
    final decoded = jsonDecode(py.stdout as String) as Map<String, Object?>;
    expect(dartResult.digest, equals(decoded['inputs_blake3']));
    expect(dartResult.hash16, equals(decoded['hash16']));
    expect(dartResult.files.length, equals(decoded['file_count']));
  });

  test('computeInputsBlake3 rejects bad identifiers, empty dirs, and intermediate symlinks', () {
    final temp = Directory.systemTemp.createTempSync('rust_prebuilt_sec_');
    addTearDown(() => temp.deleteSync(recursive: true));
    _createSamplePackage(temp);

    for (final badName in const <String>['..', '.', '-bad']) {
      expect(
        computeInputsBlake3(
          temp,
          PrebuiltRustConfig(
            baseUrl: 'https://example.invalid/',
            crateName: badName,
            assetName: 'src/ffi.dart',
          ),
        ),
        isNull,
      );
    }

    Directory('${temp.path}/empty').createSync();
    expect(
      computeInputsBlake3(
        temp,
        const PrebuiltRustConfig(
          baseUrl: 'https://example.invalid/',
          crateName: 'demo_ffi',
          assetName: 'src/ffi.dart',
          inputPaths: <String>['empty'],
        ),
      ),
      isNull,
    );

    if (!Platform.isWindows) {
      final outside = Directory('${temp.path}/outside')..createSync();
      File('${outside.path}/x.rs').writeAsStringSync('fn x(){}');
      Link('${temp.path}/symdir').createSync(outside.path);
      expect(
        computeInputsBlake3(
          temp,
          const PrebuiltRustConfig(
            baseUrl: 'https://example.invalid/',
            crateName: 'demo_ffi',
            assetName: 'src/ffi.dart',
            inputPaths: <String>['symdir/x.rs'],
          ),
        ),
        isNull,
      );
    }
  });

  test('fetches, verifies, caches, and emits canonical CodeAsset with dir deps', () async {
    final temp = Directory.systemTemp.createTempSync('rust_prebuilt_http_');
    addTearDown(() => temp.deleteSync(recursive: true));
    final pkgDir = _createSamplePackage(
      Directory('${temp.path}/pkg')..createSync(),
    );
    final outDir = Directory('${temp.path}/out')..createSync();
    final sharedDir = Directory('${temp.path}/shared')..createSync();

    final rawBinary = utf8.encode('FAKE-MACHO-DYLIB-PAYLOAD-12345');
    final gzBinary = gzip.encode(rawBinary);
    final rawHash = blake3Hex(rawBinary);
    final gzHash = blake3Hex(gzBinary);

    const probeConfig = PrebuiltRustConfig(
      baseUrl: 'https://example.invalid/',
      crateName: 'demo-ffi',
      assetName: 'src/ffi.dart',
    );
    final digest = computeInputsBlake3(pkgDir, probeConfig)!;
    final sumsName = 'demo-ffi-${digest.hash16}-BLAKE3SUMS';
    final assetName = 'demo-ffi-${digest.hash16}-aarch64-apple-darwin.gz';
    final sumsBody =
        '# $prebuiltFormatVersion\n'
        '# inputs_blake3: ${digest.digest}\n'
        '# crate: demo-ffi\n'
        '# lib: demo-ffi\n'
        '$gzHash  $assetName  raw:$rawHash  size:${rawBinary.length}\n';

    var hits = 0;
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.listen((req) async {
      hits++;
      if (req.uri.path == '/dl/$sumsName') {
        req.response
          ..statusCode = HttpStatus.movedTemporarily
          ..headers.set(HttpHeaders.locationHeader, '/cdn/$sumsName');
        await req.response.close();
      } else if (req.uri.path == '/cdn/$sumsName') {
        req.response.write(sumsBody);
        await req.response.close();
      } else if (req.uri.path == '/dl/$assetName') {
        req.response.add(gzBinary);
        await req.response.close();
      } else {
        req.response.statusCode = HttpStatus.notFound;
        await req.response.close();
      }
    });

    final config = PrebuiltRustConfig(
      baseUrl: 'http://127.0.0.1:${server.port}/dl/',
      crateName: 'demo-ffi',
      assetName: 'src/ffi.dart',
    );
    final input = _makeInput(
      packageRoot: pkgDir,
      outDir: outDir,
      outDirShared: sharedDir,
    );
    final output = BuildOutputBuilder();
    final ok = await tryFetchPrebuiltRustAsset(
      input: input,
      output: output,
      config: config,
      environment: const <String, String>{},
      allowInsecureLoopback: true,
      log: (_) {},
    );
    expect(ok, isTrue);
    expect(hits, equals(3));

    final built = output.build();
    expect(built.assets.code.length, equals(1));
    final asset = built.assets.code.single;
    expect(asset.id, equals('package:demo_pkg/src/ffi.dart'));
    expect(asset.linkMode, isA<DynamicLoadingBundled>());
    expect(asset.file!.pathSegments.last, equals('libdemo_ffi.dylib'));
    expect(File.fromUri(asset.file!).readAsBytesSync(), equals(rawBinary));
    // 3 files + 2 traversed directories
    expect(built.dependencies.length, equals(5));

    // Second invocation must hit local cache with zero HTTP requests
    final output2 = BuildOutputBuilder();
    final ok2 = await tryFetchPrebuiltRustAsset(
      input: input,
      output: output2,
      config: config,
      environment: const <String, String>{},
      allowInsecureLoopback: true,
      log: (_) {},
    );
    expect(ok2, isTrue);
    expect(hits, equals(3));
  });

  test('rejects tampered archive, gzip bomb, and duplicate BLAKE3SUMS headers/entries', () async {
    final temp = Directory.systemTemp.createTempSync('rust_prebuilt_tamper_');
    addTearDown(() => temp.deleteSync(recursive: true));
    final pkgDir = _createSamplePackage(
      Directory('${temp.path}/pkg')..createSync(),
    );
    final outDir = Directory('${temp.path}/out')..createSync();
    final sharedDir = Directory('${temp.path}/shared')..createSync();

    final digest = computeInputsBlake3(
      pkgDir,
      const PrebuiltRustConfig(
        baseUrl: 'https://example.invalid/',
        crateName: 'demo-ffi',
        assetName: 'src/ffi.dart',
      ),
    )!;
    final sumsName = 'demo-ffi-${digest.hash16}-BLAKE3SUMS';
    final assetName = 'demo-ffi-${digest.hash16}-aarch64-apple-darwin.gz';

    // 1. Gzip bomb: compresses 2 MiB of zeros into ~2 KiB, declares size: 16
    final bombPayload = List<int>.filled(2 * 1024 * 1024, 0);
    final bombGz = gzip.encode(bombPayload);
    final bombGzHash = blake3Hex(bombGz);
    final fakeRawHash = blake3Hex(List<int>.filled(16, 0));

    var mode = 'bomb';
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.listen((req) async {
      if (req.uri.path == '/$sumsName') {
        if (mode == 'bomb') {
          req.response.write(
            '# $prebuiltFormatVersion\n'
            '# inputs_blake3: ${digest.digest}\n'
            '# crate: demo-ffi\n'
            '# lib: demo-ffi\n'
            '$bombGzHash  $assetName  raw:$fakeRawHash  size:16\n',
          );
        } else if (mode == 'dup_entry') {
          req.response.write(
            '# $prebuiltFormatVersion\n'
            '# inputs_blake3: ${digest.digest}\n'
            '# crate: demo-ffi\n'
            '# lib: demo-ffi\n'
            '$bombGzHash  $assetName  raw:$fakeRawHash  size:16\n'
            '$bombGzHash  $assetName  raw:$fakeRawHash  size:16\n',
          );
        } else if (mode == 'dup_header') {
          req.response.write(
            '# $prebuiltFormatVersion\n'
            '# inputs_blake3: ${digest.digest}\n'
            '# inputs_blake3: ${digest.digest}\n'
            '# crate: demo-ffi\n'
            '# lib: demo-ffi\n'
            '$bombGzHash  $assetName  raw:$fakeRawHash  size:16\n',
          );
        }
      } else {
        req.response.add(bombGz);
      }
      await req.response.close();
    });

    final cfg = PrebuiltRustConfig(
      baseUrl: 'http://127.0.0.1:${server.port}/',
      crateName: 'demo-ffi',
      assetName: 'src/ffi.dart',
    );
    final input = _makeInput(
      packageRoot: pkgDir,
      outDir: outDir,
      outDirShared: sharedDir,
    );

    for (final testMode in const <String>['bomb', 'dup_entry', 'dup_header']) {
      mode = testMode;
      expect(
        await tryFetchPrebuiltRustAsset(
          input: input,
          output: BuildOutputBuilder(),
          config: cfg,
          environment: const <String, String>{},
          allowInsecureLoopback: true,
          log: (_) {},
        ),
        isFalse,
        reason: 'mode=$testMode must fail closed',
      );
    }
  });

  test('respects opt-outs including inline TOML, static link mode, and ABI floor', () async {
    final temp = Directory.systemTemp.createTempSync('rust_prebuilt_optout_');
    addTearDown(() => temp.deleteSync(recursive: true));
    final pkgDir = _createSamplePackage(
      Directory('${temp.path}/pkg')..createSync(),
    );
    final outDir = Directory('${temp.path}/out')..createSync();
    final sharedDir = Directory('${temp.path}/shared')..createSync();

    const config = PrebuiltRustConfig(
      baseUrl: 'https://127.0.0.1:1/',
      crateName: 'demo-ffi',
      assetName: 'src/ffi.dart',
    );

    // Unsafe baseUrl with query/userInfo rejected before network
    expect(
      await tryFetchPrebuiltRustAsset(
        input: _makeInput(
          packageRoot: pkgDir,
          outDir: outDir,
          outDirShared: sharedDir,
        ),
        output: BuildOutputBuilder(),
        config: const PrebuiltRustConfig(
          baseUrl: 'https://user:pass@example.com/prebuilt/?q=1',
          crateName: 'demo-ffi',
          assetName: 'src/ffi.dart',
        ),
        environment: const <String, String>{},
        log: (_) {},
      ),
      isFalse,
    );

    // CARGO_BUILD_FROM_SOURCE=1
    expect(
      await tryFetchPrebuiltRustAsset(
        input: _makeInput(
          packageRoot: pkgDir,
          outDir: outDir,
          outDirShared: sharedDir,
        ),
        output: BuildOutputBuilder(),
        config: config,
        environment: const <String, String>{'CARGO_BUILD_FROM_SOURCE': '1'},
        log: (_) {},
      ),
      isFalse,
    );

    // CARGO_NET_OFFLINE=true
    expect(
      await tryFetchPrebuiltRustAsset(
        input: _makeInput(
          packageRoot: pkgDir,
          outDir: outDir,
          outDirShared: sharedDir,
        ),
        output: BuildOutputBuilder(),
        config: config,
        environment: const <String, String>{'CARGO_NET_OFFLINE': 'true'},
        log: (_) {},
      ),
      isFalse,
    );

    // userDefines['prebuilt'] = 0 / false
    for (final v in const <Object>[false, 0, 'false']) {
      expect(
        await tryFetchPrebuiltRustAsset(
          input: _makeInput(
            packageRoot: pkgDir,
            outDir: outDir,
            outDirShared: sharedDir,
            userDefines: <String, Object?>{'prebuilt': v},
          ),
          output: BuildOutputBuilder(),
          config: config,
          environment: const <String, String>{},
          log: (_) {},
        ),
        isFalse,
      );
    }

    // Static link mode
    expect(
      await tryFetchPrebuiltRustAsset(
        input: _makeInput(
          packageRoot: pkgDir,
          outDir: outDir,
          outDirShared: sharedDir,
          linkModePreference: LinkModePreference.static,
        ),
        output: BuildOutputBuilder(),
        config: config,
        environment: const <String, String>{},
        log: (_) {},
      ),
      isFalse,
    );

    // Lower Android API (21 < 24)
    expect(
      await tryFetchPrebuiltRustAsset(
        input: _makeInput(
          packageRoot: pkgDir,
          outDir: outDir,
          outDirShared: sharedDir,
          targetOS: OS.android,
          targetArch: Architecture.arm64,
          androidApi: 21,
        ),
        output: BuildOutputBuilder(),
        config: config,
        environment: const <String, String>{},
        log: (_) {},
      ),
      isFalse,
    );

    // Lower iOS deployment target (14 < 15.0)
    expect(
      await tryFetchPrebuiltRustAsset(
        input: _makeInput(
          packageRoot: pkgDir,
          outDir: outDir,
          outDirShared: sharedDir,
          targetOS: OS.iOS,
          targetArch: Architecture.arm64,
          iosMajor: 14,
        ),
        output: BuildOutputBuilder(),
        config: config,
        environment: const <String, String>{},
        log: (_) {},
      ),
      isFalse,
    );

    // .cargo/config.toml inline table net = { retry = 2, offline = true }
    Directory('${pkgDir.path}/.cargo').createSync();
    File(
      '${pkgDir.path}/.cargo/config.toml',
    ).writeAsStringSync('net = { retry = 2, offline = true } # comment\n');
    expect(
      await tryFetchPrebuiltRustAsset(
        input: _makeInput(
          packageRoot: pkgDir,
          outDir: outDir,
          outDirShared: sharedDir,
        ),
        output: BuildOutputBuilder(),
        config: config,
        environment: const <String, String>{},
        log: (_) {},
      ),
      isFalse,
    );
  });

  test('reproducibleCargoEnvironment injects Apple and Android 16KB flags', () {
    final temp = Directory.systemTemp.createTempSync('rust_prebuilt_env_');
    addTearDown(() => temp.deleteSync(recursive: true));
    final outDir = Directory('${temp.path}/out')..createSync();
    final sharedDir = Directory('${temp.path}/shared')..createSync();

    final iosEnv = reproducibleCargoEnvironment(
      environment: const <String, String>{'HOME': '/Users/dev'},
      packageRoot: '/work/pkg',
      isWindows: false,
      input: _makeInput(
        packageRoot: temp,
        outDir: outDir,
        outDirShared: sharedDir,
        targetOS: OS.iOS,
      ),
    );
    expect(
      iosEnv['CARGO_ENCODED_RUSTFLAGS'],
      contains('-headerpad_max_install_names'),
    );

    final androidEnv = reproducibleCargoEnvironment(
      environment: const <String, String>{'HOME': '/Users/dev'},
      packageRoot: '/work/pkg',
      isWindows: false,
      input: _makeInput(
        packageRoot: temp,
        outDir: outDir,
        outDirShared: sharedDir,
        targetOS: OS.android,
        targetArch: Architecture.arm64,
      ),
    );
    expect(
      androidEnv['CARGO_ENCODED_RUSTFLAGS'],
      contains('max-page-size=16384'),
    );
  });
}
