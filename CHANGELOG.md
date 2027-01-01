## [1.33.1](https://github.com/adlerre/mod_repudiator/compare/v1.33.0...v1.33.1) (2027-01-01)


### Bug Fixes

* stop statd and tokend before the SELinux module is removed ([791b041](https://github.com/adlerre/mod_repudiator/commit/791b041078e889b36fbf9534dffc1528e808ba02))

# [1.33.0](https://github.com/adlerre/mod_repudiator/compare/v1.32.1...v1.33.0) (2027-01-01)


### Features

* add packages for Rocky Linux 10 ([dc1774c](https://github.com/adlerre/mod_repudiator/commit/dc1774cb8eb5de6f386a06e332f09f3adba49d30))
* log when the clock of a peer differs too much ([06dcf15](https://github.com/adlerre/mod_repudiator/commit/06dcf1526845efdcf618ea1da20be77979290a54))

## [1.32.1](https://github.com/adlerre/mod_repudiator/compare/v1.32.0...v1.32.1) (2026-12-28)


### Bug Fixes

* answer WebDAV clients in the POW range with 429 instead of the challenge ([20f92c7](https://github.com/adlerre/mod_repudiator/commit/20f92c7745d28637499380e0638148b5af07d956))

# [1.32.0](https://github.com/adlerre/mod_repudiator/compare/v1.31.0...v1.32.0) (2026-12-21)


### Bug Fixes

* browsers load the new dashboard and token pages after an update ([a9186f5](https://github.com/adlerre/mod_repudiator/commit/a9186f59d27a1f15a990a454d3eb03c7bd5e34bb))


### Features

* hide the already handled rule suggestions in the dashboard ([6c73079](https://github.com/adlerre/mod_repudiator/commit/6c73079e18f9a7946bacb937c1db9fd310e4c8e2))
* rule suggestions for paths, User-Agents and ASNs in repudiator-statd ([1dd1e69](https://github.com/adlerre/mod_repudiator/commit/1dd1e69c2f71315db46432d5074002a505fd1e8e))
* SuggestIgnore and a shorter text output of the rule suggestions ([6ea0b5f](https://github.com/adlerre/mod_repudiator/commit/6ea0b5fcd65bcb8d82629722bd048fba0c5d0058))

# [1.31.0](https://github.com/adlerre/mod_repudiator/compare/v1.30.0...v1.31.0) (2026-12-14)


### Features

* admin view and token retrieval in repudiator-tokend ([af42bf2](https://github.com/adlerre/mod_repudiator/commit/af42bf2e42b15665a6fd1d3329e8b312c3c6dd97))
* packages, systemd unit and SELinux policy for repudiator-tokend ([74df916](https://github.com/adlerre/mod_repudiator/commit/74df91614dc915ba3b0199f06665935d4ab26699))
* quotas, reminders and renewal requests in repudiator-tokend ([3a14883](https://github.com/adlerre/mod_repudiator/commit/3a14883dd14eb0d59f402f2cfea2756afbd61c26))
* repudiator-tokend skeleton (configuration, database, token creation, API) ([1edb132](https://github.com/adlerre/mod_repudiator/commit/1edb132f5676b1a1b53bd223e708b6396e565502))
* revocation list of repudiator-tokend fetched by repudiatord ([77e0b54](https://github.com/adlerre/mod_repudiator/commit/77e0b54b2c1c8cc53407c5ed01d8cd48d5e65ce1))
* suspend tokens over their quota until the period ends instead of revoking them ([75796e7](https://github.com/adlerre/mod_repudiator/commit/75796e78cac6e0601fd97898f2b096b086f26022))
* token requests in repudiator-tokend (form, confirmation mail) ([ef64e8c](https://github.com/adlerre/mod_repudiator/commit/ef64e8c2bd6ecb0a6ca1cc23b05653bb8ba7f00f))

# [1.30.0](https://github.com/adlerre/mod_repudiator/compare/v1.29.0...v1.30.0) (2026-12-14)


### Bug Fixes

* license of the RPM packages is GPLv3+ ([4ddfdad](https://github.com/adlerre/mod_repudiator/commit/4ddfdad401d65f564eadf99cf22e33d6c4ccdad9))
* top lists of the dashboard overflow on narrow screens ([a8f7104](https://github.com/adlerre/mod_repudiator/commit/a8f7104a610d891a8d35d2e8d4140bb7b29514f1))


### Features

* country flags in the dashboard's top list ([5a2ced0](https://github.com/adlerre/mod_repudiator/commit/5a2ced0e7f81d1abeabb435ccb6753f11e051d39))
* Debian packages for Debian 13 and Ubuntu 24.04 ([413e732](https://github.com/adlerre/mod_repudiator/commit/413e7329d0160e2ec8a8ad1cab704c32ad7952bd))

# [1.29.0](https://github.com/adlerre/mod_repudiator/compare/v1.28.1...v1.29.0) (2026-12-13)


### Features

* cluster-wide token limits in counters mode ([c6a4cf1](https://github.com/adlerre/mod_repudiator/commit/c6a4cf147040fd7d703693c54c9860b31e4f3a32))
* counters mode for the peer exchange ([2b36315](https://github.com/adlerre/mod_repudiator/commit/2b36315078e0c9f2fe6398c85bc8dd1e82c0b372))
* emergency mode under volumetric attacks ([70887fd](https://github.com/adlerre/mod_repudiator/commit/70887fda98d479dcf4b9285b8f1e856691673689))
* share network and ASN counts in counters mode ([61ab38d](https://github.com/adlerre/mod_repudiator/commit/61ab38d2bea283f036a9b60b92b8e8249f9c16b1))
* show the emergency mode in repudiator-statd and the dashboard ([b0606c1](https://github.com/adlerre/mod_repudiator/commit/b0606c1674b7020bdec9a6299702de1b2fb53dd9))

## [1.28.1](https://github.com/adlerre/mod_repudiator/compare/v1.28.0...v1.28.1) (2026-12-13)


### Bug Fixes

* keep the hour rollup of repudiator-statd from losing hours ([be9f334](https://github.com/adlerre/mod_repudiator/commit/be9f3341f26fe52366ddc52888503c8835d87602))

# [1.28.0](https://github.com/adlerre/mod_repudiator/compare/v1.27.1...v1.28.0) (2026-12-12)


### Bug Fixes

* allow the NoNewPrivileges transition into repudiator_statd_t ([0ebdd22](https://github.com/adlerre/mod_repudiator/commit/0ebdd2217101861edee16fb8921136663a20cebe))
* log why the API of repudiator-statd can't listen ([d396766](https://github.com/adlerre/mod_repudiator/commit/d396766c8160397421d9ee3577c65f7ab9603d3c))


### Features

* aggregates and top lists in repudiator-statd ([5b4bcaf](https://github.com/adlerre/mod_repudiator/commit/5b4bcaf3cbf3e60c422e299c6b831f0a959d8a7c))
* dashboard for repudiator-statd ([ba571a9](https://github.com/adlerre/mod_repudiator/commit/ba571a9a97a34d11dbe84248d15f580164693f78))
* export request and connection events to a stats server ([d63b15b](https://github.com/adlerre/mod_repudiator/commit/d63b15bd1485ab2c00604eca5280e7bf7b3cd5f3))
* HTTP API of repudiator-statd ([e7e6231](https://github.com/adlerre/mod_repudiator/commit/e7e62313adb072b6b50161f04491167fe926017f))
* optional query string and IP anonymization for the stats export ([c5f5f0d](https://github.com/adlerre/mod_repudiator/commit/c5f5f0d21832181c21887003315cacf3453a07a3))
* RPM, systemd unit and SELinux domain for repudiator-statd ([8e62f6b](https://github.com/adlerre/mod_repudiator/commit/8e62f6bf7dc1958e138e3fd344ac3f12af4c4126))
* signed event batches and the repudiator-statd receiver ([4a01d96](https://github.com/adlerre/mod_repudiator/commit/4a01d96159ae300596de0dae45f14813ad811533))

## [1.27.1](https://github.com/adlerre/mod_repudiator/compare/v1.27.0...v1.27.1) (2026-12-11)


### Bug Fixes

* send the state page with the WARN or BLOCK status ([ddcc917](https://github.com/adlerre/mod_repudiator/commit/ddcc9175abcd20cf27743f3105b968ca122590d0))

# [1.27.0](https://github.com/adlerre/mod_repudiator/compare/v1.26.1...v1.27.0) (2026-12-10)


### Bug Fixes

* count requests per scan window instead of until a pause ([055ea67](https://github.com/adlerre/mod_repudiator/commit/055ea675209e32c5d22acb6fe5c74e37dde4e1ca))


### Features

* check the peer exchange in check_repudiator_stats ([7ae9569](https://github.com/adlerre/mod_repudiator/commit/7ae956915179fea6d72c76dcc3f76bc298311041))

## [1.26.1](https://github.com/adlerre/mod_repudiator/compare/v1.26.0...v1.26.1) (2026-12-09)


### Bug Fixes

* **ci:** keep the RPMs of both mock builds ([0720cf4](https://github.com/adlerre/mod_repudiator/commit/0720cf4768d0a7709b3cb7d07a12a3ecc96c8bf6))

# [1.26.0](https://github.com/adlerre/mod_repudiator/compare/v1.25.1...v1.26.0) (2026-12-09)


### Bug Fixes

* follow the threshold direction in the POW range ([51fc992](https://github.com/adlerre/mod_repudiator/commit/51fc99264f0c948d06156f4fa7ee27de519e511f))
* show the abuse, backend and peer reputation on the state page ([b6dff30](https://github.com/adlerre/mod_repudiator/commit/b6dff30710fe96efbc9833f3ecc2d79514608bbd))


### Features

* add connection level protection ([91a7472](https://github.com/adlerre/mod_repudiator/commit/91a7472acb6b3dda96757cb78fbe36f646e00935))
* dampen the reputation of external services with signed tokens ([8b73f14](https://github.com/adlerre/mod_repudiator/commit/8b73f14282702fc2e535a79b1610153d9cec4f1c))
* limit the rate and concurrency per token ([547a2f3](https://github.com/adlerre/mod_repudiator/commit/547a2f34b6622fc5acfd2d3e7d17a3273ea1307f))
* penalize a high error ratio per IP ([f9a341e](https://github.com/adlerre/mod_repudiator/commit/f9a341e96fae8099ac17d6b14c762416e8da83d9))
* penalize the backend time used per IP ([ed282ff](https://github.com/adlerre/mod_repudiator/commit/ed282ffc108e22eeef991608cfa657b5b973bfd0))
* share runtime state between child processes ([05dd97b](https://github.com/adlerre/mod_repudiator/commit/05dd97bc98b314a1ecb7674b7a219b7ccba4d246))
* share the reputation with peer proxy servers ([1a02efe](https://github.com/adlerre/mod_repudiator/commit/1a02efe9ad5ecaea27c1479f09330e1ed827abb2))
* suspend 5xx penalties during a backend outage ([2882c09](https://github.com/adlerre/mod_repudiator/commit/2882c096210c90d3ed7957ab09e2a9a333d609a3))
* suspend tokens with a high share of abusive responses ([47e9442](https://github.com/adlerre/mod_repudiator/commit/47e9442489b50d3030ab95568ca4c65a6d5f1b07))

## [1.25.1](https://github.com/adlerre/mod_repudiator/compare/v1.25.0...v1.25.1) (2026-11-30)


### Bug Fixes

* correct log messages, ASN output and compiler warnings ([028d8f3](https://github.com/adlerre/mod_repudiator/commit/028d8f33194b16c155778e7cf5c97b6866b11608))
* memory safety, signed POW tokens/cookies and stats consistency ([#21](https://github.com/adlerre/mod_repudiator/issues/21)) ([4319d3b](https://github.com/adlerre/mod_repudiator/commit/4319d3b369c3f396078a51a40408f2c35904a0f8))
* unique POW challenges without NUL bytes ([0e53fd3](https://github.com/adlerre/mod_repudiator/commit/0e53fd3bbe710ef29400ace99c7263096cc6fc63))
* use IPv4 prefix length for IPv4 lookups in IPv6 MaxMind databases ([e17a624](https://github.com/adlerre/mod_repudiator/commit/e17a624cb87d17723c875e8452d18faf86f6a1f3))


### Performance Improvements

* reduce per-request work and lock contention ([a854514](https://github.com/adlerre/mod_repudiator/commit/a8545141f1ae6582036bc69d10403cab82b24311))
* use keyed hash index for request, network and ASN lookups ([ed90a96](https://github.com/adlerre/mod_repudiator/commit/ed90a96fca18ebc346147439fe9051a0b3b97c35))

# [1.25.0](https://github.com/adlerre/mod_repudiator/compare/v1.24.2...v1.25.0) (2026-11-18)


### Bug Fixes

* improve PCRE2 error handling and limits ([#20](https://github.com/adlerre/mod_repudiator/issues/20)) ([b41c6b6](https://github.com/adlerre/mod_repudiator/commit/b41c6b66ade070979b6cfd2d42ea7f34f64e6cab))
* update README to match last changes ([9c15598](https://github.com/adlerre/mod_repudiator/commit/9c15598b5388e790c0193e826e6b5c3a13dc9c02))


### Features

* switch to server-based configuration and its override-ability o… ([#19](https://github.com/adlerre/mod_repudiator/issues/19)) ([450d9de](https://github.com/adlerre/mod_repudiator/commit/450d9de0ec518f90716cca726c76d098f9ef7d45))

# [1.24.2](https://github.com/adlerre/mod_repudiator/compare/v1.24.1...v1.24.2) (2026-09-26)


### Bug Fixes

* improve code quality ([fe059df](https://github.com/adlerre/mod_repudiator/commit/fe059df47ca3b5ebde9f6bb2478fea38dfa2059e))

## [1.24.1](https://github.com/adlerre/mod_repudiator/compare/v1.24.0...v1.24.1) (2026-09-25)


### Bug Fixes

* asn output ([27f0018](https://github.com/adlerre/mod_repudiator/commit/27f0018e13836d9c992b61541c6a88496f01786f))

# [1.24.0](https://github.com/adlerre/mod_repudiator/compare/v1.23.4...v1.24.0) (2026-09-25)


### Bug Fixes

* possible buffer overflow ([7ee07f1](https://github.com/adlerre/mod_repudiator/commit/7ee07f184617e1ac9833c3bbbcd4a8fec30ea63f))


### Features

* improve thread safety ([#18](https://github.com/adlerre/mod_repudiator/issues/18)) ([ad7cfbb](https://github.com/adlerre/mod_repudiator/commit/ad7cfbbbbbca118c94d449f5be978a53c723c2cd))

## [1.23.4](https://github.com/adlerre/mod_repudiator/compare/v1.23.3...v1.23.4) (2026-09-25)


### Bug Fixes

* fix uri encoding ([08e5bc6](https://github.com/adlerre/mod_repudiator/commit/08e5bc6c9db8869448c69b629fbbac16ffe6624f))
* improve code quality ([fabe5b6](https://github.com/adlerre/mod_repudiator/commit/fabe5b653c7a169457702c6cddeed834a99daa94))

## [1.23.3](https://github.com/adlerre/mod_repudiator/compare/v1.23.2...v1.23.3) (2026-09-24)


### Bug Fixes

* switch to binary base64 from apr ([f67a1b9](https://github.com/adlerre/mod_repudiator/commit/f67a1b9afcf1cbcce1ec6f7e3884f3b874c8e200))

## [1.23.2](https://github.com/adlerre/mod_repudiator/compare/v1.23.1...v1.23.2) (2026-09-24)


### Bug Fixes

* code quality improvement ([16e4055](https://github.com/adlerre/mod_repudiator/commit/16e405561e4d0fa6986d207ebd004966f2b00280))
* fix reallocArray ([51db275](https://github.com/adlerre/mod_repudiator/commit/51db275f35713225812079487445b004d9cf53d0))
* improve code style ([71162ff](https://github.com/adlerre/mod_repudiator/commit/71162ff89fcab8a0704d11da01e41a66c3752bba))
* more fixes to reallocArray ([9fe79ca](https://github.com/adlerre/mod_repudiator/commit/9fe79ca2bea7203f4aca126e2cd436e53234b255))
* use apr_pstrdup instead of strdup ([3c05461](https://github.com/adlerre/mod_repudiator/commit/3c0546164735d4b26f361076c6df714746c4008a))

## [1.23.1](https://github.com/adlerre/mod_repudiator/compare/v1.23.0...v1.23.1) (2026-09-24)


### Bug Fixes

* prevent double free ([520c19d](https://github.com/adlerre/mod_repudiator/commit/520c19d4a6d092f9681c0e1eab37e1df0331d090))

# [1.23.0](https://github.com/adlerre/mod_repudiator/compare/v1.22.1...v1.23.0) (2026-09-24)


### Features

* cleanup requests greater scan time ([a97c779](https://github.com/adlerre/mod_repudiator/commit/a97c7798b26c74d16e9c3a523f14b72531ca58b8))

## [1.22.1](https://github.com/adlerre/mod_repudiator/compare/v1.22.0...v1.22.1) (2026-09-23)


### Bug Fixes

* progressbar color ([b9b7e72](https://github.com/adlerre/mod_repudiator/commit/b9b7e72eef80bc396299fc96b7ce1053a4bf12f8))

# [1.22.0](https://github.com/adlerre/mod_repudiator/compare/v1.21.0...v1.22.0) (2026-09-20)


### Bug Fixes

* variable usage ([ac8ffd6](https://github.com/adlerre/mod_repudiator/commit/ac8ffd64a6ab1f8a10fe704168d2996925eb066c))


### Features

* check also languages ([34c9a2d](https://github.com/adlerre/mod_repudiator/commit/34c9a2d8d1bf8f95a02e7c83ccae1a3e49560cb8))

# [1.21.0](https://github.com/adlerre/mod_repudiator/compare/v1.20.0...v1.21.0) (2026-09-19)


### Features

* count failed client information checks ([4d3789a](https://github.com/adlerre/mod_repudiator/commit/4d3789a7696eac1bd64b090a20037e2aea02eec3))
* implement cookie pseudo encryption ([#16](https://github.com/adlerre/mod_repudiator/issues/16)) ([5742eb3](https://github.com/adlerre/mod_repudiator/commit/5742eb3d6ae19ee7b31b44b6a801860ad8605f35))
* output failed client information checks ([1335047](https://github.com/adlerre/mod_repudiator/commit/13350471a47fd2036c8a4538693f094940714dac))
* output failed client information checks ([4ff2bde](https://github.com/adlerre/mod_repudiator/commit/4ff2bded3ea18faf2e51b2f812429fe72effd7fd))

# [1.20.0](https://github.com/adlerre/mod_repudiator/compare/v1.19.3...v1.20.0) (2026-09-18)


### Bug Fixes

* check validity of config values ([78a1802](https://github.com/adlerre/mod_repudiator/commit/78a1802a53e15ce939cd2c28da161f0f6d832bbf))
* version string output ([836f5fd](https://github.com/adlerre/mod_repudiator/commit/836f5fdc18ee82335d486c068a4eb1bbced697bd))


### Features

* check also expire value ([b7a20e9](https://github.com/adlerre/mod_repudiator/commit/b7a20e98520d1c3f94d322e7fddb7e962bd4ebe5))

## [1.19.3](https://github.com/adlerre/mod_repudiator/compare/v1.19.2...v1.19.3) (2026-09-18)


### Bug Fixes

* version string ([4b0d26e](https://github.com/adlerre/mod_repudiator/commit/4b0d26e4ef4b9251443af5eb1f436a2a510255f8))

## [1.19.2](https://github.com/adlerre/mod_repudiator/compare/v1.19.1...v1.19.2) (2026-09-18)


### Bug Fixes

* handler order ([1385dc1](https://github.com/adlerre/mod_repudiator/commit/1385dc10fec01fd49613eefd02f843250c87fcf3))

## [1.19.1](https://github.com/adlerre/mod_repudiator/compare/v1.19.0...v1.19.1) (2026-09-18)


### Bug Fixes

* write of stats file ([39b2f46](https://github.com/adlerre/mod_repudiator/commit/39b2f46ba1268e3884125d96557e5ab5db6ae1e8))

# [1.19.0](https://github.com/adlerre/mod_repudiator/compare/v1.18.1...v1.19.0) (2026-09-18)


### Bug Fixes

* compiler error ([7a08598](https://github.com/adlerre/mod_repudiator/commit/7a085983a220db0eeac17e14bfa2dc8459b8d39c))
* some possible leaks and overflows ([49517c6](https://github.com/adlerre/mod_repudiator/commit/49517c698176388f855ac872ebe8f715a9ea8ec6))


### Features

* output version ([fc74f83](https://github.com/adlerre/mod_repudiator/commit/fc74f834b584e2d435a102798d6301b5e66bed62))

## [1.18.1](https://github.com/adlerre/mod_repudiator/compare/v1.18.0...v1.18.1) (2026-09-17)


### Bug Fixes

* add file lock checks ([46f40bc](https://github.com/adlerre/mod_repudiator/commit/46f40bcff9c3617f1395ed64989d24f24220144a))

# [1.18.0](https://github.com/adlerre/mod_repudiator/compare/v1.17.0...v1.18.0) (2026-09-17)


### Bug Fixes

* don't output state template on HEAD ([479acf8](https://github.com/adlerre/mod_repudiator/commit/479acf83240a4b99c2603617087ee001f197db39))


### Features

* bump versions ([23eb13c](https://github.com/adlerre/mod_repudiator/commit/23eb13c51f57de5eb7343e7c4778e436ed0c5401))
* use localhost as default ([03d8972](https://github.com/adlerre/mod_repudiator/commit/03d897235db84b1bad7b4e3d283ffa72de866a5e))

# [1.17.0](https://github.com/adlerre/mod_repudiator/compare/v1.16.1...v1.17.0) (2026-09-17)


### Bug Fixes

* set file permission for repudiator_stats file ([6f12858](https://github.com/adlerre/mod_repudiator/commit/6f128583c626de9ca0a102c6a9d8062b4e60e693))


### Features

* add port option ([98bf7f8](https://github.com/adlerre/mod_repudiator/commit/98bf7f87468fa1e70964ac2aed11a3fa3f2df5fe))

## [1.16.1](https://github.com/adlerre/mod_repudiator/compare/v1.16.0...v1.16.1) (2026-09-17)


### Bug Fixes

* don't check handler ([9ef8cb6](https://github.com/adlerre/mod_repudiator/commit/9ef8cb6faa43077d42780d24d9ed066af3832816))

# [1.16.0](https://github.com/adlerre/mod_repudiator/compare/v1.15.1...v1.16.0) (2026-09-17)


### Bug Fixes

* redirect of post and put ([090fad9](https://github.com/adlerre/mod_repudiator/commit/090fad98b7afdbbafd934d5a697e963e2fa4c165))


### Features

* implement simple statistics ([#15](https://github.com/adlerre/mod_repudiator/issues/15)) ([0fe20c6](https://github.com/adlerre/mod_repudiator/commit/0fe20c624ceb8c5df81ee81e18488a17c32651c7))

## [1.15.1](https://github.com/adlerre/mod_repudiator/compare/v1.15.0...v1.15.1) (2026-09-14)


### Bug Fixes

* reset country and asn reputation ([0adcf2e](https://github.com/adlerre/mod_repudiator/commit/0adcf2ef2faddc42671b883e483e55129b672030))

# [1.15.0](https://github.com/adlerre/mod_repudiator/compare/v1.14.0...v1.15.0) (2026-09-14)


### Bug Fixes

* possible buffer overflow ([2b08f8b](https://github.com/adlerre/mod_repudiator/commit/2b08f8bb9afb8a3460e0164efe957dc8ae626ebc))


### Features

* output headline and give some description ([30fbef3](https://github.com/adlerre/mod_repudiator/commit/30fbef3dd7dab7d4488a96ddffe62f25fcffed7f))

# [1.14.0](https://github.com/adlerre/mod_repudiator/compare/v1.13.0...v1.14.0) (2026-09-14)


### Features

* make pow challenge difficulty configurable ([#14](https://github.com/adlerre/mod_repudiator/issues/14)) ([29dfafa](https://github.com/adlerre/mod_repudiator/commit/29dfafa6660f56e794b6bec6e65a6ae02c98e00f))

# [1.13.0](https://github.com/adlerre/mod_repudiator/compare/v1.12.0...v1.13.0) (2026-09-13)


### Bug Fixes

* add missing meta tags ([2dc0b80](https://github.com/adlerre/mod_repudiator/commit/2dc0b80fcc834096a2d8638995c7198286893534))
* template ([a065fd7](https://github.com/adlerre/mod_repudiator/commit/a065fd78adedf853583b016b84097cfbdc4a6836))
* use Node 24 ([#12](https://github.com/adlerre/mod_repudiator/issues/12)) ([8f7a518](https://github.com/adlerre/mod_repudiator/commit/8f7a51840861dfa456cd52987ba0e11b2b31057e))


### Features

* add translations ([411ceea](https://github.com/adlerre/mod_repudiator/commit/411ceea4ffd69551e589f8f966ecce8ca153a6e6))
* implement POW challenge ([#13](https://github.com/adlerre/mod_repudiator/issues/13)) ([d84472d](https://github.com/adlerre/mod_repudiator/commit/d84472d97cfc7e37094fc6d2811a72f80fdbb5f2))
* output score ([3f9a3dc](https://github.com/adlerre/mod_repudiator/commit/3f9a3dc6cd77219e9abe5ecc4d6848fbb76c03b9))

# [1.12.0](https://github.com/adlerre/mod_repudiator/compare/v1.11.2...v1.12.0) (2026-03-30)


### Features

* implemented an option to use own state template to inform about… ([#11](https://github.com/adlerre/mod_repudiator/issues/11)) ([2cd4c1d](https://github.com/adlerre/mod_repudiator/commit/2cd4c1d45c0907a9c32ac221d38aa4b963763641))

## [1.11.2](https://github.com/adlerre/mod_repudiator/compare/v1.11.1...v1.11.2) (2025-11-21)


### Bug Fixes

* fix empty country code on request ([059396b](https://github.com/adlerre/mod_repudiator/commit/059396bd5e875ea49d55f314bf0daa5b1399b29e))

## [1.11.1](https://github.com/adlerre/mod_repudiator/compare/v1.11.0...v1.11.1) (2025-11-20)


### Bug Fixes

* fix calculation of country reputation ([045affd](https://github.com/adlerre/mod_repudiator/commit/045affd7288603df5743383a0842a04c070ba1e8))

# [1.11.0](https://github.com/adlerre/mod_repudiator/compare/v1.10.0...v1.11.0) (2025-11-20)


### Features

* implement country based reputation ([973a87c](https://github.com/adlerre/mod_repudiator/commit/973a87cddd1a434ff18a8e40e6214ecc1f2c4a99))

# [1.10.0](https://github.com/adlerre/mod_repudiator/compare/v1.9.0...v1.10.0) (2025-06-19)


### Features

* add changelog to rpm ([#9](https://github.com/adlerre/mod_repudiator/issues/9)) ([05147b6](https://github.com/adlerre/mod_repudiator/commit/05147b6343b56e34d8ce438ba86d37c51a5ad0cf))

# [1.9.0](https://github.com/adlerre/mod_repudiator/compare/v1.8.1...v1.9.0) (2025-05-19)


### Bug Fixes

* ignore case and allow also on/off ([e1506e7](https://github.com/adlerre/mod_repudiator/commit/e1506e7ba974275416359636245c08ba580880ae))
* update readme ([d16c32d](https://github.com/adlerre/mod_repudiator/commit/d16c32dac2d0ad6c81ccd56d53b9296f41e5de85))


### Features

* use apache's internal functions to parse config ([5a2ea30](https://github.com/adlerre/mod_repudiator/commit/5a2ea30e0df950e325c5ccd86a75feb38421c1bf))

## [1.8.1](https://github.com/adlerre/mod_repudiator/compare/v1.8.0...v1.8.1) (2025-05-19)


### Bug Fixes

* fixing segmentation fault ([2d187c6](https://github.com/adlerre/mod_repudiator/commit/2d187c6977a71634cd16592b2944feec49cb04e5))

# [1.8.0](https://github.com/adlerre/mod_repudiator/compare/v1.7.1...v1.8.0) (2025-05-18)


### Features

* output version on startup ([#8](https://github.com/adlerre/mod_repudiator/issues/8)) ([645424c](https://github.com/adlerre/mod_repudiator/commit/645424ce8b24347145ed33805e2380aaf76f2386))

## [1.7.1](https://github.com/adlerre/mod_repudiator/compare/v1.7.0...v1.7.1) (2025-05-17)


### Bug Fixes

* it was too much ([f25d2cb](https://github.com/adlerre/mod_repudiator/commit/f25d2cb603d0777ff11ecc19251d4c1a4dab8165))

# [1.7.0](https://github.com/adlerre/mod_repudiator/compare/v1.6.0...v1.7.0) (2025-05-17)


### Features

* add more bad user-agents ([00f7680](https://github.com/adlerre/mod_repudiator/commit/00f7680268c4708123601133d2bf9247122cecc3))

# [1.6.0](https://github.com/adlerre/mod_repudiator/compare/v1.5.1...v1.6.0) (2025-05-15)


### Features

* option to append raw URI to redirect URL ([a54a5ee](https://github.com/adlerre/mod_repudiator/commit/a54a5eee2880951985f62f74a21c1a5149f5d297))

## [1.5.1](https://github.com/adlerre/mod_repudiator/compare/v1.5.0...v1.5.1) (2025-05-12)


### Bug Fixes

* unset reputation header to prevent merging ([ff37bd2](https://github.com/adlerre/mod_repudiator/commit/ff37bd20006c2e2ec15f4473c6be0e42348de924))

# [1.5.0](https://github.com/adlerre/mod_repudiator/compare/v1.4.1...v1.5.0) (2025-05-11)


### Bug Fixes

* rename to what it is and fix handling ([df25485](https://github.com/adlerre/mod_repudiator/commit/df254856481d4233e91a1a9ab4451062da1a9d6c))


### Features

* add delay feature for evil mode ([10bca72](https://github.com/adlerre/mod_repudiator/commit/10bca72ad3b3e4827a25e7df55c70f6b974b0005))

## [1.4.1](https://github.com/adlerre/mod_repudiator/compare/v1.4.0...v1.4.1) (2025-05-10)


### Bug Fixes

* free memory ([4fbbbfc](https://github.com/adlerre/mod_repudiator/commit/4fbbbfc1ae5cb9fe85e439fcbb808be5dd107078))

# [1.4.0](https://github.com/adlerre/mod_repudiator/compare/v1.3.1...v1.4.0) (2025-05-10)


### Bug Fixes

* add some more URI examples ([f7f1456](https://github.com/adlerre/mod_repudiator/commit/f7f145663b4f34a030a778e91febb019b5081424))


### Features

* add evil redirect URL ([f52d1d4](https://github.com/adlerre/mod_repudiator/commit/f52d1d411608db67a2a1457d92c32a8e42fe3cee))

## [1.3.1](https://github.com/adlerre/mod_repudiator/compare/v1.3.0...v1.3.1) (2025-05-10)


### Bug Fixes

* randomize redirect ([e393e69](https://github.com/adlerre/mod_repudiator/commit/e393e69b4e944cc20f01ce7ae96c4ca655560f84))

# [1.3.0](https://github.com/adlerre/mod_repudiator/compare/v1.2.0...v1.3.0) (2025-05-09)


### Features

* EVIL MODE ([4c877ae](https://github.com/adlerre/mod_repudiator/commit/4c877ae50d47f697a09bc17db9d9c647e284b2b8))

# [1.2.0](https://github.com/adlerre/mod_repudiator/compare/v1.1.0...v1.2.0) (2025-05-09)


### Bug Fixes

* fixing set of netmask if ASN DB isn't configured ([29dd724](https://github.com/adlerre/mod_repudiator/commit/29dd7247f5aaed46d8fed4b9ffee10f7cbfe826f))


### Features

* add RC-based reputation scoring ([4ce463d](https://github.com/adlerre/mod_repudiator/commit/4ce463d5f15366f86550688d986b51bb05efe098))
* add X-Reputation header ([8c08aac](https://github.com/adlerre/mod_repudiator/commit/8c08aac661b756fa7020d0921e4d5a26feebbb45))

# [1.1.0](https://github.com/adlerre/mod_repudiator/compare/v1.0.3...v1.1.0) (2025-05-09)


### Bug Fixes

* make cleaner code ([34e2c85](https://github.com/adlerre/mod_repudiator/commit/34e2c85a006fdb62e68517f096e6f8ed6668f2c5))
* set mask also on error or if not found ([bbad26f](https://github.com/adlerre/mod_repudiator/commit/bbad26f256d922fbb26981b55483b42476143c3d))


### Features

* add fail2ban support ([bc50500](https://github.com/adlerre/mod_repudiator/commit/bc5050072bb5d63ec0c0da251e671a1092ef1ee2))

## [1.0.3](https://github.com/adlerre/mod_repudiator/compare/v1.0.2...v1.0.3) (2025-05-08)


### Bug Fixes

* release RPMs direct ([369461a](https://github.com/adlerre/mod_repudiator/commit/369461a2f19e494c1a1707d39517fe861fd64efb))
* snprintf instead of sprintf ([933721a](https://github.com/adlerre/mod_repudiator/commit/933721a5d985364951072faf46121cdeb1872ec6))
* use release version instead for tag ([b70fa3e](https://github.com/adlerre/mod_repudiator/commit/b70fa3ee4bdd4a6450e2608c4bc07962429e37ac))

## [1.0.2](https://github.com/adlerre/mod_repudiator/compare/v1.0.1...v1.0.2) (2025-05-08)


### Bug Fixes

* release workflow ([dc81f5b](https://github.com/adlerre/mod_repudiator/commit/dc81f5b479c2b8ae5896a6b051e985529b11805c))

## [1.0.1](https://github.com/adlerre/mod_repudiator/compare/v1.0.0...v1.0.1) (2025-05-08)


### Bug Fixes

* artifact release ([fb4ac5f](https://github.com/adlerre/mod_repudiator/commit/fb4ac5f75cc9c37c77bc8ee909231ccb14014a5a))

# 1.0.0 (2025-05-08)


### Bug Fixes

* add includes ([66eee26](https://github.com/adlerre/mod_repudiator/commit/66eee26a4bda92347c3d6be061d82a5505e68aee))
* add missing lib include ([4d4816f](https://github.com/adlerre/mod_repudiator/commit/4d4816fea92a999acef15b28c2ebdf1fc628b265))
* cleanup example config ([a9257eb](https://github.com/adlerre/mod_repudiator/commit/a9257eb424df5a6c4965f1af51e695f9a7251d6e))


### Features

* add release workflow ([2a66084](https://github.com/adlerre/mod_repudiator/commit/2a66084ad5ffc501c371ae9af88b44fbc81fa5b5))
* build RPM packages ([#3](https://github.com/adlerre/mod_repudiator/issues/3)) ([d871b7f](https://github.com/adlerre/mod_repudiator/commit/d871b7f686c988bd2394ee7b88e03d220b760981))
