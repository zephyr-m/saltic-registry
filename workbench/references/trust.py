# Эталоны для trust: цепочки сертификатов и подписи CertificateVerify TLS 1.3,
# сделанные openssl (корень → промежуточный → сервер; EC P-256 и RSA 2048 с
# SHA-256) — openssl же и подтверждает каждую верную цепочку (openssl verify) и
# подпись (openssl dgst -verify); отказы: чужой хост, просрочен, ещё не начался,
# испорченная подпись, нет промежуточного, чужой корень, схема rsa_pkcs1_sha256
# в CertificateVerify и ключ P-521 (Unsupported). С trust 7 — цепочки на P-384
# и смешанные с ECDSA-SHA384 / SHA512 и RSA-SHA384 / SHA512, CertificateVerify
# ECDSA P-384 SHA-384 и RSA-PSS SHA-384 / SHA-512. С trust 9 — строгая цепочка:
# промежуточный не CA и без basicConstraints, pathlen (у промежуточного и у корня),
# keyUsage листа и CA, extendedKeyUsage, критическое неизвестное расширение (у листа
# и у промежуточного), схема CertificateVerify против ключа. Пишет cases.saltic — группу CASES:
#   [«chain», хост, сейчас ГГГГММДДЧЧММССZ, hex корня, hex цепочки через «,»,
#    yes или имя ошибки]
#   [«spoken», hex сертификата, схема, hex подписи, hex хеша переписки, yes или ошибка]
#   [«ocsp», сейчас, hex цепочки через «,», hex OCSPResponse, статус или ошибка] — с trust 12:
#   OCSP stapling (живые ответы LIVE и свои от openssl ocsp -index; описано ниже)
#   python3 -I workbench/references/trust.py
import calendar, os, subprocess, tempfile, time

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "security", "vouch", "trust", "checks")
NOW = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + 86400))
SPOKEN = b" " * 64 + b"TLS 1.3, server CertificateVerify\x00"

# Живые ответы OCSP из рукопожатий 06.12.2026 (probe.saltic tls13, путь ocsp): сайт,
# «сейчас» для проверки (в сроке ответа), hex OCSPResponse, листа и издателя.
LIVE = [
    ("amazon.com", "20261206120000Z",
     "308201d30a0100a08201cc308201c806092b0601050507300101048201b9308201b530819ea2160414944fd45d8be4a4e2a680fefdd8f900efa3be0257180f32303236313230363038313535375a307330713049300906052b0e03021a05000414ba14a9ab8164c6afb43c9d29383ae6f9d257abe90414944fd45d8be4a4e2a680fefdd8f900efa3be025702100562231a126b090fc419272bc8cf6b8a8000180f32303236313230363038303030305aa011180f32303236313231333037303030305a300d06092a864886f70d01010b05000382010100746e5950666892fd99b6075a30a30ac235c6b6ed7dbc694236f5affb8099e0f796e7f4da561db9a1ab7338d6c66ad124357a58d228aa15435996e65c1517bcc32ba1b1da02b00b32edb29c1c78948d13c65362a131b258b47e04bad7238515aa1a9395a51da7d1e7d303c9130a06ab18ea1a6a0298d5a69703c9a5b8ffbd802f4145980278a951fa8d4135d274650241304382d89a0f194c3287e7702bd2e15eaebdcb0f63bd0383d601c8b504a77ed833f197c66f52655474b2e1092f1888c0650a32e6e7d13847d5d0fd534e1729bd8ad97504651ca38f6abb10a9556233171090bd6e24e927e3489fd77a7905aa1c03260d8e92e2f7de912dec23b4448f38",
     "30820a953082097da00302010202100562231a126b090fc419272bc8cf6b8a300d06092a864886f70d01010b05003060310b300906035504061302555331153013060355040a130c446967694365727420496e6331193017060355040b13107777772e64696769636572742e636f6d311f301d0603550403131647656f547275737420544c5320525341204341204731301e170d3236303932303030303030305a170d3237303430353233353935395a30183116301406035504030c0d2a2e7065672e61327a2e636f6d30820122300d06092a864886f70d01010105000382010f003082010a0282010100996a426c60b04d698fb9f85d884c9512f5bf0bd90baba7a6a48542a6edc3b4eabd430abb432e4c0afe039337c8e8e8a008c2dc317a834b50612675203e4ec5291375940c4403eb9ff661311ee430ae7688d7a09ae78bc8c55c92d23e24197dcecdbe9e0fe44018b3df5d68a851ebbd29727810e277a18bb9b6caf13a5f111cc71a8a139f8c2a0e0aca2aa028cbfe879b290a6e9a812889e25f11f0237947107a0a1038402cc21ee6383667093cf3a8321cd7945af3ec35bcaea524b114b55a4c505f3f90952947131967097151847eb2138c4754ce9f9f16250bc9be362174ac0e42ba9917bcffb944734e10604ee117055ba2d9ee3ac4c89c4f802027ad97570203010001a38207913082078d301f0603551d23041830168014944fd45d8be4a4e2a680fefdd8f900efa3be0257301d0603551d0e041604149515f1414ec227f0a2171403b07e927de9cc538a3082049a0603551d11048204913082048d820c616d617a6f6e2e636f2e756b82137565646174612e616d617a6f6e2e636f2e756b82107777772e616d617a6f6e2e636f2e756b82176f726967696e2d7777772e616d617a6f6e2e636f2e756b820d2a2e7065672e61327a2e636f6d820a616d617a6f6e2e636f6d8208616d7a6e2e636f6d82117565646174612e616d617a6f6e2e636f6d820d75732e616d617a6f6e2e636f6d820e7777772e616d617a6f6e2e636f6d820c7777772e616d7a6e2e636f6d8214636f72706f726174652e616d617a6f6e2e636f6d8211627579626f782e616d617a6f6e2e636f6d82116970686f6e652e616d617a6f6e2e636f6d820d79702e616d617a6f6e2e636f6d820f686f6d652e616d617a6f6e2e636f6d82156f726967696e2d7777772e616d617a6f6e2e636f6d82166f726967696e322d7777772e616d617a6f6e2e636f6d82216275636b6579652d72657461696c2d776562736974652e616d617a6f6e2e636f6d8212687564646c65732e616d617a6f6e2e636f6d8209616d617a6f6e2e6465820d7777772e616d617a6f6e2e646582146f726967696e2d7777772e616d617a6f6e2e6465820c616d617a6f6e2e636f2e6a708209616d617a6f6e2e6a70820d7777772e616d617a6f6e2e6a7082107777772e616d617a6f6e2e636f2e6a7082176f726967696e2d7777772e616d617a6f6e2e636f2e6a7082102a2e61612e7065672e61327a2e636f6d82102a2e61622e7065672e61327a2e636f6d82102a2e61632e7065672e61327a2e636f6d82186f726967696e2d7777772e616d617a6f6e2e636f6d2e617582117777772e616d617a6f6e2e636f6d2e617582102a2e627a2e7065672e61327a2e636f6d820d616d617a6f6e2e636f6d2e617582186f726967696e322d7777772e616d617a6f6e2e636f2e6a70822d65646765666c6f772e6165726f2e3464356164316432622d66726f6e746965722e616d617a6f6e2e636f2e6a70822e65646765666c6f772e6165726f2e3034663031613835652d66726f6e746965722e616d617a6f6e2e636f6d2e6175822b65646765666c6f772e6165726f2e3437636632633863392d66726f6e746965722e616d617a6f6e2e636f6d822a65646765666c6f772e6165726f2e6162653263326632332d66726f6e746965722e616d617a6f6e2e6465822d65646765666c6f772e6165726f2e6266626463336361312d66726f6e746965722e616d617a6f6e2e636f2e756b823065646765666c6f772d64702e6165726f2e3464356164316432622d66726f6e746965722e616d617a6f6e2e636f2e6a70823165646765666c6f772d64702e6165726f2e3034663031613835652d66726f6e746965722e616d617a6f6e2e636f6d2e6175822e65646765666c6f772d64702e6165726f2e3437636632633863392d66726f6e746965722e616d617a6f6e2e636f6d823065646765666c6f772d64702e6165726f2e6266626463336361312d66726f6e746965722e616d617a6f6e2e636f2e756b822d65646765666c6f772d64702e6165726f2e6162653263326632332d66726f6e746965722e616d617a6f6e2e6465821873686f702e627573696e6573732e616d617a6f6e2e636f6d303e0603551d20043730353033060667810c0102013029302706082b06010505070201161b687474703a2f2f7777772e64696769636572742e636f6d2f435053300e0603551d0f0101ff0404030205a030130603551d25040c300a06082b06010505070301303f0603551d1f043830363034a032a030862e687474703a2f2f6364702e67656f74727573742e636f6d2f47656f5472757374544c53525341434147312e63726c307606082b06010505070101046a3068302606082b06010505073001861a687474703a2f2f7374617475732e67656f74727573742e636f6d303e06082b060105050730028632687474703a2f2f636163657274732e67656f74727573742e636f6d2f47656f5472757374544c53525341434147312e637274300c0603551d130101ff040230003082017f060a2b06010401d6790204020482016f0482016b01690077004c63dc98e59c1dab88f61e8a3ddeae8fab44a3377b5f9b94c3fba19cfcc1be26000001a0bc3501900000040300483046022100e283113b6bfb8ad88f0500768b195ad0997e840d477df78f0deaed5d904ac0d10221009ef4f0e37cb0f582666aab6075cc5d0f600bf18c3570fc5c4b751d1eb12042cd007600d6d58da9d01753f36a4aa0c7574902afebc7dc2cd38cd9f764c80c89191e9f02000001a0bc3501a20000040300473045022071b3d0d610e77c118322f068bc224493b99eb30052932cb2e45ca892ffd1954e02210092865607b6b7dce500949ba51f00088d3d26740b5038bfc9159e9b4cf61cdcce00760044c2bd0ce9140e64a5c94a01930a5aa1bb35970e00ee111689682a1c44d7b566000001a0bc3501d80000040300473045022100da9e7e29adc95ddbde2a49c6e1bef7a91bc2de80bcdb1ff5203f972603f737800220401f6c78505243c6fbe85ea86f49890f86f838dea9d21a14ec8c0750378e2833300d06092a864886f70d01010b050003820101007e417c8c1b25ee8de2b149887b38d75d6241ca5ce893e816c2656d23736d421512f1f27c41ad460a5c59077f544f495fbb862c791bb9f6912986a449757f6fcae1a1c31d101f9b234f4a2bfeb24514a8ec788c94debad6431433c8884d2a8fd0b37cfa0018cf1667b8feb29e3e3937f56960eea47009f266db27a92fad731ded3c25fe5ac256f95a2fb7aee7cbf60c7c7afc3ccb7206488a854c3ba91b58ab551d3d35acbc73dd65f6e275bc9aa00c01739331913f0d936b4fc9c880f5a8660e5564eb2c457ffdebc9a42be630738818117f7456f56297b1106557ce4b34017d773ef490182f37d78ffca73708ce090adadb8abea4b8394fd94d93feccfe1fda",
     "3082048d30820375a00302010202100d07782a133fc6f9a57296e131ffd179300d06092a864886f70d01010b05003061310b300906035504061302555331153013060355040a130c446967694365727420496e6331193017060355040b13107777772e64696769636572742e636f6d3120301e06035504031317446967694365727420476c6f62616c20526f6f74204732301e170d3137313130323132323333375a170d3237313130323132323333375a3060310b300906035504061302555331153013060355040a130c446967694365727420496e6331193017060355040b13107777772e64696769636572742e636f6d311f301d0603550403131647656f547275737420544c532052534120434120473130820122300d06092a864886f70d01010105000382010f003082010a0282010100be17e8ecbe290acbfeb92d6131fd332408322e59e821d4d830be6e10c884a03fba14e5defd7a8c921b7bce842df0ff78c432e8a9a07d5f06da7b9b4b53a6c61b021721e1703badfb83eb085481a8de12b2d5c6889630f902fc39d4bdb822ef804999d062b861d049decbc2cb97a531061bd7d85dc6d354de5201362a0df6dec5b6314ccc15256a156fa96b04480cde0041aa28808b2f34d31bb536ad3b25d08842406c36916d65b21986c0d27f394658fe30126050dceebb73e657905af60dcad7044b476a6f341a9d92361a2ed94e54ed47ac0cbff180b2baff477be939c454c494549919f15799afe214225be82ebb632dbaae81bd13dce6175be0905349010203010001a38201403082013c301d0603551d0e04160414944fd45d8be4a4e2a680fefdd8f900efa3be0257301f0603551d230418301680144e2254201895e6e36ee60ffafab912ed06178f39300e0603551d0f0101ff040403020186301d0603551d250416301406082b0601050507030106082b0601050507030230120603551d130101ff040830060101ff020100303406082b0601050507010104283026302406082b060105050730018618687474703a2f2f6f6373702e64696769636572742e636f6d30420603551d1f043b30393037a035a0338631687474703a2f2f63726c332e64696769636572742e636f6d2f4469676943657274476c6f62616c526f6f7447322e63726c303d0603551d200436303430320604551d2000302a302806082b06010505070201161c68747470733a2f2f7777772e64696769636572742e636f6d2f435053300d06092a864886f70d01010b05000382010100821c043a82e9c5a9c865125c08e301c630b0ae2288617b2b0786f7b8b5449cf5930661468a3aa2b53526d0589e3cc1738fbfb179a71c99379a53f22f5c6e200b7db0c782efebeb791205e701410b4302379b1b1f084d37527329b89f35e3f9a33a59750166902a3e9de062291e87a8803e2cc4cc08c32ebf6921186b8f1e6b43cdee06984199b582f217c110a5ae588cfb95ea4d82aff3775f11694f7851a6dff7bac53f65bf707ca3ed5a9a339d9e3fe38735a7daf315c658ad6923dc0fbb4cd0491341a63f67e15e13f50ff5d57c85bf874c8224612257d1a59bfb8639adc35c79666c07314b2091ada1be641900ee1e1278ce98f25ffb3014693c2cfa97c6"),
    ("example.com", "20261206120000Z",
     "308201520a0100a082014b3082014706092b060105050730010104820138308201343081dba1533051310b300906035504061302555331183016060355040a0c0f53534c20436f72706f726174696f6e3128302606035504030c1f436c6f7564666c61726520544c532049737375696e67204543432043412033180f32303236313230323139333930305a307330713049300906052b0e03021a05000414f0e907d20c31f211f5311c95a317fa0b9e01cb6c04148303fde7f6f54a4d1541f4ed2216d3320a3eca66021077288510df7e2b1d5b1ebc349a11db618000180f32303236313230323139333930305aa011180f32303236313230393139333930305a300a06082a8648ce3d0403020348003045022100a46ad5f011861adc115cc95fc7dec1a74ebfaead6a23d172635b382dead182cb02205f0a9521778b8bf66e9e3b294bddfc611860c48ec27757312b09ab8577180634",
     "308203e83082038ea003020102021077288510df7e2b1d5b1ebc349a11db61300a06082a8648ce3d0403023051310b300906035504061302555331183016060355040a0c0f53534c20436f72706f726174696f6e3128302606035504030c1f436c6f7564666c61726520544c532049737375696e67204543432043412033301e170d3236313132343233343833345a170d3237303232323233353330385a30163114301206035504030c0b6578616d706c652e636f6d3059301306072a8648ce3d020106082a8648ce3d030107034200042b55c796a7bc4ff5f9eaa7ee97a70e607a3f6f394d374b4dd2263ac988ff1bff86f605fceae55bc3b0491efc9b19a82d641c2a1e23b6d41247a005f04e845df7a38202813082027d300c0603551d130101ff04023000301f0603551d230418301680148303fde7f6f54a4d1541f4ed2216d3320a3eca66306c06082b060105050701010460305e303906082b06010505073002862d687474703a2f2f692e63662d692e73736c2e636f6d2f436c6f7564666c6172652d544c532d492d45332e636572302106082b060105050730018615687474703a2f2f6f2e63662d692e73736c2e636f6d30250603551d11041e301c820b6578616d706c652e636f6d820d2a2e6578616d706c652e636f6d30230603551d20041c301a3008060667810c010201300e060c2b0601040182a9300103010130130603551d25040c300a06082b0601050507030130530603551d1f044c304a3048a046a0448642687474703a2f2f632e63662d692e73736c2e636f6d2f616538303165643163353562623537396437393230386230643737326163666238636333613230382e63726c300e0603551d0f0101ff040403020780300f06092b0601040182da4b2c0402050030820105060a2b06010401d6790204020481f60481f300f100760046a23967c60db64687c66f3df999947693a6a611208457d555e7e3d0a1d9b646000001a20fff3d8100000403004730450221009a315c410943abd71a4b0c81685f9f9825a17e8d2be92363117cf49c40272e2902201f94d0a5bc2d76f292cef29764f4d6a64448bf3b1f15e38f80c2e1332311f5db0077001c9f682ce9faf0456950f81b968a87dddb3210d84ce6c8b2e382524ac4cf599f000001a20fff3d980000040300483046022100d49df94a653cda1ae3bb2bc9d23dd804ff82fddfba4f78fb95da8ea88cfd382f022100be6e4ff3dce92e4dd3ac01c647185135d21cab07f71a118b0dd8c02b5228718b300a06082a8648ce3d040302034800304502206866bd6fe16e3c7a544489e588d692250726f1a43960fb4c76ddb245bb46e44a022100efb265cfb4e80777707cd25aac57efe8ca61fe22d01cc6a04a95d3311c79ebe5",
     "308202e230820269a003020102021031eee88afb87cd9ef8336604743f9b27300a06082a8648ce3d040303304f310b300906035504061302555331183016060355040a0c0f53534c20436f72706f726174696f6e3126302406035504030c1d53534c2e636f6d20544c53205472616e73697420454343204341205232301e170d3235303532393139343934355a170d3335303532373139343934345a3051310b300906035504061302555331183016060355040a0c0f53534c20436f72706f726174696f6e3128302606035504030c1f436c6f7564666c61726520544c532049737375696e672045434320434120333059301306072a8648ce3d020106082a8648ce3d03010703420004fd1d14148e23429326cf70d089d7b11e72ac3e5d595281df1cf5d625b9d67707850b8d12b12b3f40b91f7206e0ff40520a9349f8c971b07eeee0a34551184474a38201233082011f30120603551d130101ff040830060101ff020100301f0603551d2304183016801432a2c7d8588bff7fc03cf2556933eccecc1fbc97304806082b06010505070101043c303a303806082b06010505073002862c687474703a2f2f636572742e73736c2e636f6d2f53534c2e636f6d2d544c532d542d4543432d52322e63657230110603551d20040a300830060604551d2000301d0603551d250416301406082b0601050507030206082b06010505070301303d0603551d1f043630343032a030a02e862c687474703a2f2f63726c732e73736c2e636f6d2f53534c2e636f6d2d544c532d542d4543432d52322e63726c301d0603551d0e041604148303fde7f6f54a4d1541f4ed2216d3320a3eca66300e0603551d0f0101ff040403020186300a06082a8648ce3d04030303670030640230645bf7604c0ae5dfaa71e8b54c5b37c72efd29143f8ff41a0e6338ab676692d88c2c40f1dbd2b41d64c6393608534e4e023028b00d4ef57e1b58551ba551ce7be4726ba0b5e08fe064a6406e6dd1e76f6f9a3e9087ecb3fa40d43f5e6f4d8aa77103"),
    ("apple.com", "20261206120000Z",
     "308203670a0100a08203603082035c06092b06010505073001010482034d3082034930819ea2160414a7cb20adeefd589207d97e36b8942149eeb6c5e2180f32303236313230363035353534335a307330713049300906052b0e03021a0500041499a13d5e339d6899f2f62d3449ca0fb7ad56a71d0414e085487d13a6d310199f5ccb6b782492f8ae1bae021051eb4e756ec2c87c0daa9fa3328bbcee8000180f32303236313230363035353534335aa011180f32303236313230363231353534325a300a06082a8648ce3d0403020349003046022100bc06884028f9816abb06af4ff32965ed7027eae2c3cb69c9c3f60330e37c3ec80221008bee7f91f98bbbde16f183d0490bb5e4e59d7201078f6c7596c2103880742e37a082024d3082024930820245308201eaa0030201020210263ccb0400b721b45b98861f55a5725d300a06082a8648ce3d0403023051310b300906035504061302555331133011060355040a130a4170706c6520496e632e312d302b060355040313244170706c65205075626c696320455620536572766572204543432043412031202d204731301e170d3236313131313139313634365a170d3236313232363139313634355a306d310b300906035504061302555331133011060355040a0c0a4170706c6520496e632e3149304706035504030c404170706c65205075626c696320455620536572766572204543432043412031202d204731204f43535020526573706f6e646572204d47312032303236313131313059301306072a8648ce3d020106082a8648ce3d03010703420004bbb42ba80bd486cf531451ea275e523778ff842805c4a329474b81b1331e7fa9801f4d481b857876237905942bb4b70fc4a1b56294a3d121c337aa7b69aa84dfa38187308184300c0603551d130101ff04023000301f0603551d23041830168014e085487d13a6d310199f5ccb6b782492f8ae1bae300f06092b06010505073001050402050030130603551d25040c300a06082b06010505070309301d0603551d0e04160414a7cb20adeefd589207d97e36b8942149eeb6c5e2300e0603551d0f0101ff040403020780300a06082a8648ce3d0403020349003046022100f88f06d785d953b98583fbe50da6e96d001d2ccaca008f9c349dcb05715daf7a022100cddbbf262dd01bd629fc8cb79428b49ea5ee2de3d66c0dbd5e5cf56ffe861e17",
     "308205ca30820571a003020102021051eb4e756ec2c87c0daa9fa3328bbcee300a06082a8648ce3d0403023051310b300906035504061302555331133011060355040a130a4170706c6520496e632e312d302b060355040313244170706c65205075626c696320455620536572766572204543432043412031202d204731301e170d3236313131363136353134325a170d3237303230393230323235325a3081c3311d301b060355040f0c1450726976617465204f7267616e697a6174696f6e31133011060b2b0601040182373c02010313025553311b3019060b2b0601040182373c0201020c0a43616c69666f726e69613111300f060355040513084330383036353932310b30090603550406130255533113301106035504080c0a43616c69666f726e69613112301006035504070c09437570657274696e6f31133011060355040a0c0a4170706c6520496e632e3112301006035504030c096170706c652e636f6d3059301306072a8648ce3d020106082a8648ce3d0301070342000417c4572aaa43102680bfb9114734432faf9e4283579da53de40cc3e42a31b093fcb9a02493942c54c58c311e1a1c7126aca64cf408f7240a4f7a542f5d010095a38203b6308203b2300c0603551d130101ff04023000301f0603551d23041830168014e085487d13a6d310199f5ccb6b782492f8ae1bae307a06082b06010505070101046e306c303206082b060105050730028626687474703a2f2f63657274732e6170706c652e636f6d2f61706576736563633167312e646572303606082b06010505073001862a687474703a2f2f6f6373702e6170706c652e636f6d2f6f63737030332d6170657673656363316731303130140603551d11040d300b82096170706c652e636f6d30600603551d20045930573048060567810c0101303f303d06082b06010505070201163168747470733a2f2f7777772e6170706c652e636f6d2f6365727469666963617465617574686f726974792f7075626c6963300b06096086480186fd6c020130130603551d25040c300a06082b0601050507030130350603551d1f042e302c302aa028a0268624687474703a2f2f63726c2e6170706c652e636f6d2f61706576736563633167312e63726c301d0603551d0e04160414e07c167921f84a95d79c431f0d0ba7726af46b39300e0603551d0f0101ff040403020780300f06092a864886f76364065604020500308201ff060a2b06010401d679020402048201ef048201eb01e90077004c63dc98e59c1dab88f61e8a3ddeae8fab44a3377b5f9b94c3fba19cfcc1be26000001a1e54eb3850000040300483046022100fa6d25ecb0ab8ad38913f77ef73473b8cac1a95c644e0746ae27616d01893190022100b29c9531d9fa5a6e0887f30519498ffc4b70ade7384677994d9280670c7c9e19007f008eca470bacde6af3a206b0a47a84b746fe1fc6bf953e25e69b4ee40248f3c6e8000001a1e54eb48c0008000005004a900c9e0403004830460221009d3ba4a38c64f902519347c7dfca97a9233740bc6a2e168dc4be00bac46bbdbc0221009ebfb26ff2b287031e964efe0ec0c089d63722252d6e186a0485d103e4b34d1c00760046a23967c60db64687c66f3df999947693a6a611208457d555e7e3d0a1d9b646000001a1e54eb385000004030047304502201c9491bd9cebd3adf7b24b9d8b6f7a6b193b914b34cf5ce5135c4010d476c42b022100d40db5fe298030524913e84dc89c704803692bde2ef534e319598a2a9284f78c007500001a5d1a1c2d9375b6485578f82f71a1ae6eef397d297c8ae3157bcadee1a01e000001a1e54eb374000004030046304402207069f65544547613d9444f7be9810729984c98ea8efa71beffa7dbc1501ab28302202233893747d68e3b89630e96e0e633df981700e1163eda1361d1d3111304e3a8300a06082a8648ce3d040302034700304402202fced0a6ec6151c8e26d7c8f6d7055ec165a8c5ce29eea8ddc73d0769652b80b02202de863638709b63899a53d4bc08c27b5f8638bb6eed6b935e0e999cccae25834",
     "308203b230820338a00302010202100cabaad1cec4e97cc2665881d02138f7300a06082a8648ce3d0403033061310b300906035504061302555331153013060355040a130c446967694365727420496e6331193017060355040b13107777772e64696769636572742e636f6d3120301e06035504031317446967694365727420476c6f62616c20526f6f74204733301e170d3230303432393132333435325a170d3330303431303233353935395a3051310b300906035504061302555331133011060355040a130a4170706c6520496e632e312d302b060355040313244170706c65205075626c696320455620536572766572204543432043412031202d2047313059301306072a8648ce3d020106082a8648ce3d0301070342000429f8e15ab987440498ff169086f9e0e142655f86fd0318fcc6cf8d135bc05e5b18a961339ae052e278062853ededdad83d1592ad0380434cee37629acb666eb3a38201e0308201dc301d0603551d0e04160414e085487d13a6d310199f5ccb6b782492f8ae1bae301f0603551d23041830168014b3db48a4f9a1c5d8ae3641cc1163696229bc4bc6300e0603551d0f0101ff040403020186301d0603551d250416301406082b0601050507030106082b0601050507030230120603551d130101ff040830060101ff020100303406082b0601050507010104283026302406082b060105050730018618687474703a2f2f6f6373702e64696769636572742e636f6d30420603551d1f043b30393037a035a0338631687474703a2f2f63726c332e64696769636572742e636f6d2f4469676943657274476c6f62616c526f6f7447332e63726c3081dc0603551d200481d43081d13081c506096086480186fd6c02013081b7302806082b06010505070201161c68747470733a2f2f7777772e64696769636572742e636f6d2f43505330818a06082b06010505070202307e0c7c416e7920757365206f66207468697320436572746966696361746520636f6e737469747574657320616363657074616e6365206f66207468652052656c79696e672050617274792041677265656d656e74206c6f63617465642061742068747470733a2f2f7777772e64696769636572742e636f6d2f7270612d75613007060567810c0101300a06082a8648ce3d0403030368003065023100c872c04ffe2206ec62e3f34785975ee0f64ef029c6dbf037a063b436c8e9a1ed9257de07afe269607ac1cd3f21c9e292023067457c9169cf6c33c28d15d837fbb2d62225bdb148ed242ea41a64721a6eaf578a008440ddf63764e2afbb6f9ce589de"),
]

def run(*words):
    return subprocess.run(list(words), check=True, capture_output=True).stdout

def der(path):
    return run("openssl", "x509", "-in", path, "-outform", "DER")

def key(work, name, kind):
    path = os.path.join(work, name + ".key")
    if kind == "rsa":
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path)
    else:
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + kind, "-out", path)
    return path

def ext(work, name, text):
    path = os.path.join(work, name + ".ext")
    open(path, "w").write(text)
    return path

def root(work, name, kind, digest="sha256"):
    k = key(work, name, kind)
    path = os.path.join(work, name + ".pem")
    run("openssl", "req", "-x509", "-new", "-key", k, "-out", path, "-days", "3650", "-subj", "/CN=" + name, "-" + digest,
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    return k, path

def issued(work, name, kind, parent, text, days=365, digest="sha256", start=None):
    k = key(work, name, kind)
    csr = os.path.join(work, name + ".csr")
    path = os.path.join(work, name + ".pem")
    run("openssl", "req", "-new", "-key", k, "-out", csr, "-subj", "/CN=" + name)
    command = ["openssl", "x509", "-req", "-in", csr, "-CA", parent[1], "-CAkey", parent[0], "-out", path, "-" + digest, "-extfile", ext(work, name, text)]
    if start:
        command += ["-not_before", start[0], "-not_after", start[1]]
    else:
        command += ["-days", str(days)]
    run(*command)
    return k, path

CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
LEAF = "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:shop.test,DNS:*.api.test\n"

rows = []
with tempfile.TemporaryDirectory() as work:
    for kind in ["prime256v1", "rsa"]:
        top = root(work, "root-" + kind, kind)
        middle = issued(work, "middle-" + kind, kind, top, CA)
        leaf = issued(work, "leaf-" + kind, kind, middle, LEAF)
        run("openssl", "verify", "-CAfile", top[1], "-untrusted", middle[1], leaf[1])
        chain = [der(leaf[1]).hex(), der(middle[1]).hex()]
        hexroot = der(top[1]).hex()
        rows.append(["chain", "shop.test", NOW, hexroot, ",".join(chain), "yes"])
        rows.append(["chain", "x.api.test", NOW, hexroot, ",".join(chain), "yes"])
        rows.append(["chain", "evil.test", NOW, hexroot, ",".join(chain), "WrongHost"])
        rows.append(["chain", "shop.test", "20300101000000Z", hexroot, ",".join(chain), "Expired"])
        rows.append(["chain", "shop.test", "20200101000000Z", hexroot, ",".join(chain), "Expired"])
        rows.append(["chain", "shop.test", NOW, hexroot, chain[0], "UntrustedRoot"])
        stranger = root(work, "stranger-" + kind, kind)
        rows.append(["chain", "shop.test", NOW, der(stranger[1]).hex(), ",".join(chain), "UntrustedRoot"])
        broken = bytearray(der(leaf[1]))
        broken[-5] ^= 1
        rows.append(["chain", "shop.test", NOW, hexroot, ",".join([bytes(broken).hex(), chain[1]]), "BadChain"])
        digest = os.urandom(32)
        message = os.path.join(work, "spoken-" + kind)
        open(message, "wb").write(SPOKEN + digest)
        if kind == "rsa":
            sign = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32"]
            scheme = "2052"
        else:
            sign = []
            scheme = "1027"
        signature = run("openssl", "dgst", "-sha256", "-sign", leaf[0], *sign, message)
        pub = os.path.join(work, "pub-" + kind)
        run("openssl", "pkey", "-in", leaf[0], "-pubout", "-out", pub)
        sigfile = os.path.join(work, "sig-" + kind)
        open(sigfile, "wb").write(signature)
        run("openssl", "dgst", "-sha256", "-verify", pub, *sign, "-signature", sigfile, message)
        rows.append(["spoken", der(leaf[1]).hex(), scheme, signature.hex(), digest.hex(), "yes"])
        rows.append(["spoken", der(leaf[1]).hex(), scheme, signature.hex(), os.urandom(32).hex(), "BadServerSignature"])
        rows.append(["spoken", der(leaf[1]).hex(), "1025", signature.hex(), digest.hex(), "Unsupported"])
    # с trust 7: P-384 и SHA-384 / SHA-512 — цепочки (кривая — из ключа, хеш — из OID подписи)
    for name, kinds, digests in [("ec384", ["secp384r1", "secp384r1", "prime256v1"], ["sha384", "sha384", "sha384"]),
                                 ("ec512", ["secp384r1", "prime256v1", "secp384r1"], ["sha512", "sha256", "sha512"]),
                                 ("rsa384", ["rsa", "rsa", "rsa"], ["sha512", "sha384", "sha384"])]:
        top = root(work, "root-" + name, kinds[0], digests[0])
        middle = issued(work, "middle-" + name, kinds[1], top, CA, digest=digests[1])
        leaf = issued(work, "leaf-" + name, kinds[2], middle, LEAF, digest=digests[2])
        run("openssl", "verify", "-CAfile", top[1], "-untrusted", middle[1], leaf[1])
        chain = [der(leaf[1]).hex(), der(middle[1]).hex()]
        rows.append(["chain", "shop.test", NOW, der(top[1]).hex(), ",".join(chain), "yes"])
        broken = bytearray(der(leaf[1]))
        broken[-5] ^= 1
        rows.append(["chain", "shop.test", NOW, der(top[1]).hex(), ",".join([bytes(broken).hex(), chain[1]]), "BadChain"])
    # CertificateVerify с SHA-384 / SHA-512: ECDSA P-384 (1283), RSA-PSS (2053 — соль 48, 2054 — соль 64)
    rsa_leaf = leaf
    ec_top = root(work, "root-spoken", "secp384r1", "sha384")
    ec_leaf = issued(work, "leaf-spoken", "secp384r1", ec_top, LEAF, digest="sha384")
    for holder, scheme, hashed, sign in [(ec_leaf, "1283", "sha384", []),
                                          (rsa_leaf, "2053", "sha384", ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:48"]),
                                          (rsa_leaf, "2054", "sha512", ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:64"])]:
        digest = os.urandom(48)
        message = os.path.join(work, "spoken-" + scheme)
        open(message, "wb").write(SPOKEN + digest)
        signature = run("openssl", "dgst", "-" + hashed, "-sign", holder[0], *sign, message)
        pub = os.path.join(work, "pub-" + scheme)
        run("openssl", "pkey", "-in", holder[0], "-pubout", "-out", pub)
        sigfile = os.path.join(work, "sig-" + scheme)
        open(sigfile, "wb").write(signature)
        run("openssl", "dgst", "-" + hashed, "-verify", pub, *sign, "-signature", sigfile, message)
        rows.append(["spoken", der(holder[1]).hex(), scheme, signature.hex(), digest.hex(), "yes"])
        rows.append(["spoken", der(holder[1]).hex(), scheme, signature.hex(), os.urandom(48).hex(), "BadServerSignature"])
    # не поддержано: ключ P-521 у корня (кривая)
    top = root(work, "root-521", "secp521r1", "sha512")
    leaf = issued(work, "leaf-521", "prime256v1", top, LEAF, digest="sha512")
    rows.append(["chain", "shop.test", NOW, der(top[1]).hex(), der(leaf[1]).hex(), "Unsupported"])
    # с trust 9 — строгая цепочка (RFC 5280 §4.2, RFC 8446 §4.4.2.2): basicConstraints, pathlen,
    # keyUsage, extendedKeyUsage, критическое неизвестное; верные openssl подтверждает
    # (verify -purpose sslserver), отказы — где openssl тоже отказывает, он и отказывает
    top = root(work, "root-strict", "prime256v1")
    hexroot = der(top[1]).hex()
    def strict(name, middles, leaftext, wanted, agree=True):
        parent, links = top, []
        for i, text in enumerate(middles):
            parent = issued(work, name + "-m" + str(i), "prime256v1", parent, text)
            links.insert(0, parent[1])
        leaf = issued(work, name + "-leaf", "prime256v1", parent, leaftext)
        command = ["openssl", "verify", "-purpose", "sslserver", "-CAfile", top[1]]
        for link in links:
            command += ["-untrusted", link]
        told = subprocess.run(command + [leaf[1]], capture_output=True)
        if agree:
            assert (told.returncode == 0) == (wanted == "yes"), (name, told.stdout, told.stderr)
        rows.append(["chain", "shop.test", NOW, hexroot, ",".join([der(leaf[1]).hex()] + [der(l).hex() for l in links]), wanted])
    USAGE = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:shop.test\n"
    strict("full", [CA], USAGE, "yes")
    strict("deep", ["basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign\n", CA], LEAF, "yes")
    strict("notca", ["basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyCertSign\n"], LEAF, "BadChain")
    strict("nobasic", ["keyUsage=critical,keyCertSign\n"], LEAF, "BadChain")
    strict("pathlen", ["basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n", CA], LEAF, "BadChain")
    strict("nosign", ["basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,cRLSign\n"], LEAF, "BadChain")
    strict("commit", [CA], LEAF + "keyUsage=critical,nonRepudiation\n", "BadUsage")
    # keyEncipherment без digitalSignature: openssl (правила TLS 1.2) примет, TLS 1.3 — нет
    strict("cipher", [CA], LEAF + "keyUsage=critical,keyEncipherment\n", "BadUsage", agree=False)
    strict("client", [CA], LEAF + "extendedKeyUsage=clientAuth\n", "BadUsage")
    strict("any", [CA], LEAF + "extendedKeyUsage=anyExtendedKeyUsage\n", "yes", agree=False)
    strict("unknown", [CA], LEAF + "1.3.6.1.4.1.55555.1=critical,ASN1:NULL\n", "Unsupported")
    strict("middle", [CA + "1.3.6.1.4.1.55555.2=critical,ASN1:NULL\n"], LEAF, "Unsupported")
    strict("quiet", [CA], LEAF + "1.3.6.1.4.1.55555.3=ASN1:NULL\n", "yes")
    # корень с pathlen:0 и одним промежуточным — openssl отказывает, мы тоже
    lowkey = key(work, "root-low", "prime256v1")
    lowfile = os.path.join(work, "root-low.pem")
    run("openssl", "req", "-x509", "-new", "-key", lowkey, "-out", lowfile, "-days", "3650", "-subj", "/CN=root-low",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign")
    middle = issued(work, "low-m", "prime256v1", (lowkey, lowfile), CA)
    leaf = issued(work, "low-leaf", "prime256v1", middle, LEAF)
    told = subprocess.run(["openssl", "verify", "-CAfile", lowfile, "-untrusted", middle[1], leaf[1]], capture_output=True)
    assert told.returncode != 0
    rows.append(["chain", "shop.test", NOW, der(lowfile).hex(), ",".join([der(leaf[1]).hex(), der(middle[1]).hex()]), "BadChain"])
    # схема CertificateVerify против ключа (RFC 8446 §4.2.3): 0403 — только P-256, 0503 — только
    # P-384, RSA-PSS — только rsaEncryption; 0603 (P-521) — Unsupported
    p256 = issued(work, "said-256", "prime256v1", top, LEAF)
    p384 = issued(work, "said-384", "secp384r1", top, LEAF)
    rsa = issued(work, "said-rsa", "rsa", top, LEAF)
    for holder, scheme, hashed, sign, wanted in [(p384, "1027", "sha256", [], "BadServerSignature"),
                                                  (p256, "1283", "sha384", [], "BadServerSignature"),
                                                  (p256, "1539", "sha512", [], "Unsupported"),
                                                  (rsa, "1027", "sha256", [], "BadServerSignature"),
                                                  (p256, "2052", "sha256", [], "BadServerSignature"),
                                                  (p384, "1283", "sha384", [], "yes")]:
        digest = os.urandom(32)
        message = os.path.join(work, "said-" + scheme)
        open(message, "wb").write(SPOKEN + digest)
        signature = run("openssl", "dgst", "-" + hashed, "-sign", holder[0], *sign, message)
        rows.append(["spoken", der(holder[1]).hex(), scheme, signature.hex(), digest.hex(), wanted])

    # с trust 12 — OCSP stapling (RFC 6960, RFC 6066 §8): Trust.standing(цепочка, ответ, сейчас).
    # Живые ответы LIVE — openssl ocsp подтверждает подпись и статус на их «сейчас» (-attime;
    # издатель — доверенный, -partial_chain); порча: подпись, обрезка, чужой лист, время до
    # thisUpdate и после nextUpdate. Свои ответы — openssl ocsp -index (как сервер OCSP):
    # good, revoked, unknown, подписал издатель (byName, byKey), делегированный ответчик с EKU
    # OCSPSigning — good, без EKU и выданный чужим CA — BadOcspSignature (openssl тоже
    # отказывает), CertID на SHA-256, без nextUpdate (сутки от thisUpdate), RSA; tryLater —
    # refused; пустой — absent. Строка: [«ocsp», сейчас, hex цепочки через «,», hex ответа,
    # good / unknown / refused / absent или имя ошибки]
    def stamp(seconds):
        return time.strftime("%Y%m%d%H%M%SZ", time.gmtime(seconds))

    def told(response, issuer, leaf, at, digest="-sha1"):
        path = os.path.join(work, "told.der")
        open(path, "wb").write(response)
        command = ["openssl", "ocsp", "-respin", path, "-issuer", issuer, digest, "-cert", leaf, "-CAfile", issuer, "-partial_chain", "-resp_text"]
        if at:
            command += ["-attime", str(at)]
        answer = subprocess.run(command, capture_output=True, text=True)
        text = answer.stdout + answer.stderr
        times = [" ".join(line.split(":", 1)[1].split()) for line in text.splitlines() if line.strip().startswith(("This Update:", "Next Update:"))]
        moments = sorted(set(calendar.timegm(time.strptime(t, "%b %d %H:%M:%S %Y GMT")) for t in times))
        return ("Response verify OK" in text), text.split(leaf + ": ")[-1].split()[0], moments

    def pem_of(name, data):
        path = os.path.join(work, name + ".pem")
        open(os.path.join(work, name + ".der"), "wb").write(data)
        run("openssl", "x509", "-inform", "DER", "-in", os.path.join(work, name + ".der"), "-out", path)
        return path

    chains = {}
    for site, now, response, leaf, issuer in LIVE:
        response, leaf, issuer = bytes.fromhex(response), bytes.fromhex(leaf), bytes.fromhex(issuer)
        at = calendar.timegm(time.strptime(now, "%Y%m%d%H%M%SZ"))
        leafpem, issuerpem = pem_of(site + "-leaf", leaf), pem_of(site + "-issuer", issuer)
        verified, status, moments = told(response, issuerpem, leafpem, at)
        assert verified and status == "good", (site, status)
        chain = leaf.hex() + "," + issuer.hex()
        chains[site] = (chain, leafpem, issuerpem, response, now, at)
        rows.append(["ocsp", now, chain, response.hex(), "good"])
        rows.append(["ocsp", stamp(moments[0] - 86400), chain, response.hex(), "StaleOcsp"])
        rows.append(["ocsp", stamp(moments[1] + 86400), chain, response.hex(), "StaleOcsp"])
        rows.append(["ocsp", now, chain, response[:-7].hex(), "BadOcsp"])
    for site in ["amazon.com", "example.com"]:
        chain, leafpem, issuerpem, response, now, at = chains[site]
        broken = bytearray(response)
        broken[-3] ^= 1
        verified, status, _ = told(bytes(broken), issuerpem, leafpem, at)
        assert not verified, site
        rows.append(["ocsp", now, chain, bytes(broken).hex(), "BadOcspSignature"])
    rows.append(["ocsp", "20261206120000Z", chains["example.com"][0], chains["amazon.com"][3].hex(), "ForeignOcsp"])
    rows.append(["ocsp", "20261206120000Z", chains["example.com"][0], "", "absent"])
    rows.append(["ocsp", "20261206120000Z", chains["example.com"][0], "30030a0103", "refused"])

    # свои ответы: корень (CA) выдаёт листы, openssl ocsp -index отвечает о них
    authority = root(work, "ocsp-ca", "prime256v1")
    stranger = root(work, "ocsp-stranger", "prime256v1")
    plain = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
    alive = issued(work, "ocsp-alive", "prime256v1", authority, LEAF)
    dead = issued(work, "ocsp-dead", "prime256v1", authority, LEAF)
    lost = issued(work, "ocsp-lost", "prime256v1", authority, LEAF)
    signer = issued(work, "ocsp-signer", "prime256v1", authority, plain + "extendedKeyUsage=OCSPSigning\n")
    unsigned = issued(work, "ocsp-unsigned", "prime256v1", authority, plain)
    foreign = issued(work, "ocsp-foreign", "prime256v1", stranger, plain + "extendedKeyUsage=OCSPSigning\n")
    index = os.path.join(work, "index.txt")
    def serial(cert):
        return run("openssl", "x509", "-in", cert[1], "-serial", "-noout").decode().strip().split("=")[1]
    open(index, "w").write("V\t371231000000Z\t\t" + serial(alive) + "\tunknown\t/CN=ocsp-alive\n" +
                           "R\t371231000000Z\t261201000000Z\t" + serial(dead) + "\tunknown\t/CN=ocsp-dead\n")
    def answered(ca, leaf, by, extra=(), digest="-sha1", days=("-ndays", "7")):
        request = os.path.join(work, "request.der")
        reply = os.path.join(work, "reply.der")
        run("openssl", "ocsp", digest, "-issuer", ca[1], "-cert", leaf[1], "-no_nonce", "-reqout", request)
        run("openssl", "ocsp", "-index", index, "-CA", ca[1], "-rsigner", by[1], "-rkey", by[0], "-reqin", request, "-respout", reply, *days, *extra)
        return open(reply, "rb").read()
    hour = time.time() + 3600
    for name, leaf, by, extra, digest, days, now, wanted, agree in [
            ("byName", alive, authority, ["-resp_no_certs"], "-sha1", ("-ndays", "7"), NOW, "good", True),
            ("byKey", alive, authority, ["-resp_key_id", "-resp_no_certs"], "-sha1", ("-ndays", "7"), NOW, "good", True),
            ("sha256", alive, authority, [], "-sha256", ("-ndays", "7"), NOW, "good", True),
            ("revoked", dead, authority, [], "-sha1", ("-ndays", "7"), NOW, "CertificateRevoked", True),
            ("unknown", lost, authority, [], "-sha1", ("-ndays", "7"), NOW, "unknown", True),
            ("delegated", alive, signer, [], "-sha1", ("-ndays", "7"), NOW, "good", True),
            ("delegated-revoked", dead, signer, ["-resp_key_id"], "-sha1", ("-ndays", "7"), NOW, "CertificateRevoked", True),
            ("no-eku", alive, unsigned, [], "-sha1", ("-ndays", "7"), NOW, "BadOcspSignature", False),
            ("stranger", alive, foreign, [], "-sha1", ("-ndays", "7"), NOW, "BadOcspSignature", False),
            ("no-next", alive, authority, [], "-sha1", (), stamp(hour), "good", True),
            ("no-next-old", alive, authority, [], "-sha1", (), stamp(hour + 2 * 86400), "StaleOcsp", True)]:
        response = answered(authority, leaf, by, extra, digest, days)
        verified, status, moments = told(response, authority[1], leaf[1], 0, digest)
        assert len(moments) == (1 if not days else 2), (name, moments)
        assert verified == agree, (name, verified)
        if agree:
            assert status == {"CertificateRevoked": "revoked", "StaleOcsp": "good"}.get(wanted, wanted), (name, status)
        rows.append(["ocsp", now, der(leaf[1]).hex() + "," + der(authority[1]).hex(), response.hex(), wanted])
    # RSA: корень RSA подписывает ответ сам (sha256WithRSAEncryption)
    big = root(work, "ocsp-rsa", "rsa")
    open(index, "w").write("V\t371231000000Z\t\t" + serial(alive) + "\tunknown\t/CN=ocsp-alive\n")
    held = issued(work, "ocsp-rsa-leaf", "rsa", big, LEAF)
    open(index, "a").write("V\t371231000000Z\t\t" + serial(held) + "\tunknown\t/CN=ocsp-rsa-leaf\n")
    response = answered(big, held, big)
    verified, status, _ = told(response, big[1], held[1], 0)
    assert verified and status == "good"
    rows.append(["ocsp", NOW, der(held[1]).hex() + "," + der(big[1]).hex(), response.hex(), "good"])

    # с trust 13 — хост-адрес IP (RFC 5280 §4.2.1.6, RFC 6125 §6.2.1; x509 6): сверка байтами
    # с iPAddress subjectAltName, промах — WrongHost; openssl verify -verify_ip / -verify_hostname
    # подтверждает. И недоверие к центрам на ECDSA P-256 с 15.03.2027 (решение Chrome):
    # промежуточный или корень на P-256 — DistrustedCaKey с этой даты, до неё — yes; лист на
    # P-256 и центры на P-384 / RSA — yes; openssl verify -attime подтверждает, что цепочки
    # иначе верны (недоверия к P-256 в openssl нет).
    def checked(top, links, leaf, host, at):
        command = ["openssl", "verify", "-purpose", "sslserver", "-CAfile", top[1], "-attime", str(calendar.timegm(time.strptime(at, "%Y%m%d%H%M%SZ")))]
        for link in links:
            command += ["-untrusted", link[1]]
        if host[0].isdigit() or ":" in host:
            command += ["-verify_ip", host.strip("[]")]
        else:
            command += ["-verify_hostname", host]
        return subprocess.run(command + [leaf[1]], capture_output=True).returncode == 0
    top = root(work, "root-ip", "prime256v1")
    middle = issued(work, "middle-ip", "prime256v1", top, CA)
    leaf = issued(work, "leaf-ip", "prime256v1", middle, "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:shop.test,IP:127.0.0.1,IP:2001:db8::1\n")
    only = issued(work, "leaf-ip4", "prime256v1", middle, "basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:10.1.2.3\n")
    for holder, host, wanted in [(leaf, "127.0.0.1", "yes"), (leaf, "2001:db8::1", "yes"), (leaf, "[2001:DB8:0:0:0:0:0:1]", "yes"),
                                 (leaf, "shop.test", "yes"), (leaf, "127.0.0.2", "WrongHost"), (leaf, "2001:db8::2", "WrongHost"),
                                 (only, "10.1.2.3", "yes"), (only, "::ffff:10.1.2.3", "WrongHost"), (only, "shop.test", "WrongHost")]:
        assert checked(top, [middle], holder, host, NOW) == (wanted == "yes"), (host, wanted)
        rows.append(["chain", host, NOW, der(top[1]).hex(), ",".join([der(holder[1]).hex(), der(middle[1]).hex()]), wanted])
    BEFORE, SINCE, AFTER = "20270314235959Z", "20270315000000Z", "20270401000000Z"
    for name, kinds, digests, wanted in [("all256", ["prime256v1", "prime256v1", "prime256v1"], ["sha256", "sha256", "sha256"], "DistrustedCaKey"),
                                         ("middle256", ["secp384r1", "prime256v1", "prime256v1"], ["sha384", "sha384", "sha256"], "DistrustedCaKey"),
                                         ("root256", ["prime256v1", "secp384r1", "prime256v1"], ["sha256", "sha256", "sha384"], "DistrustedCaKey"),
                                         ("all384", ["secp384r1", "secp384r1", "prime256v1"], ["sha384", "sha384", "sha384"], "yes"),
                                         ("rsa", ["rsa", "rsa", "prime256v1"], ["sha256", "sha256", "sha256"], "yes")]:
        top = root(work, "root-" + name, kinds[0], digests[0])
        middle = issued(work, "middle-" + name, kinds[1], top, CA, digest=digests[1])
        leaf = issued(work, "leaf-" + name, kinds[2], middle, LEAF, digest=digests[2])
        chain = ",".join([der(leaf[1]).hex(), der(middle[1]).hex()])
        for at, told_wanted in [(BEFORE, "yes"), (SINCE, wanted), (AFTER, wanted)]:
            assert checked(top, [middle], leaf, "shop.test", at), (name, at)
            rows.append(["chain", "shop.test", at, der(top[1]).hex(), chain, told_wanted])

lines = ["-- cases — эталоны для trust (делает workbench/references/trust.py, руками не править).", "", "CASES = ["]
for i, row in enumerate(rows):
    tail = "," if i < len(rows) - 1 else ""
    lines.append("    [" + ", ".join('"' + v + '"' for v in row) + "]" + tail)
lines.append("]")
lines.append("")
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines))
print("trust: случаев", len(rows), "→", os.path.join(HERE, "cases.saltic"))
