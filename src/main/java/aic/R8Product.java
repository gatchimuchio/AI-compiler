package aic;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** R8 product identities and capability declarations pinned to the formal design handoff. */
final class R8Product {
    static final String SEMANTIC_VERSION = "AIC.semantic.r8.1";
    static final String HANDOFF_SHA256 = "3da92acaf36da77b577b3d4dbd25389352e1e30e32a07afe307d8e3305832d55";
    private static final String SUPPLEMENT_BASIS_HANDOFF_SHA256 = "563c9ac3a3e395984fb86545ebabe57a7b74fe4ff794d8031d2e502546ae6140";
    static final String DP07_EVIDENCE_SUPPLEMENT_SHA256 = "7cf651a7d0ec5f3835c3210d30007563effdea189ffcf5748e4eb55c71f9f7aa";
    static final String DP08_LEDGER_SUPPLEMENT_SHA256 = "272a86a457648b0902a024225ce2f277be0fa81b9cf5a793ca16aa93544be2a9";
    static final String DP12_OCCURRENCE_SUPPLEMENT_SHA256 = "8f533c7d2bc5878b23b08313ba55125cac5ed8d5baeed3ebc647642dbd794566";
    static final String DP08_REFERENCE_PATH_SUPPLEMENT_SHA256 = "eeb90b4ac0d71b95f3a2fde822e2934f56283417bca95f8199c99170128941f4";
    static final String DP12_ACTOR_OUTCOME_SUPPLEMENT_SHA256 = "8c692afd88739906563809e2d8d7d2c2c0941d7c07703cb6fab6851c98fbe7c5";
    static final String DP12_ARENA_BINDING_SUPPLEMENT_SHA256 = "677407638930a4cb5c543d62c92000970e2bb60e73db985c025d9ef54bcddd44";
    static final String DP09_PRIVATE_FUNCTION_SUPPLEMENT_SHA256 = "4a44cf47fef4f28c9d8caa7555f6b9afa5f67b9474f97282c7278556d049b885";
    static final String DP12_ATOMIC_OBSERVATION_SUPPLEMENT_SHA256 = "f53e74c4c1053b79c99187b6a5bcc9c99b3a0d5973b412623fbf4c02ba23c104";
    static final String DP12_RAW_BINDING_SUPPLEMENT_SHA256 = "81fcb2b2c467a5a3eeb55084c5972bc2e607eda0bee91c203c0d81cd30aa425e";
    static final String DP12_SYNC_SUPPLEMENT_SHA256 = "cad4c937b8aba63a148fecc95c7b969b254afaffcc24b38910f1ae7829b69925";
    static final String DP12_PARTIAL_DYNAMIC_DISCARD_SUPPLEMENT_SHA256 = "ab2e47bce543bb7812c630369e60f97c266ddb5e40397827180ba5ab9837beaf";
    static final String DP12_MODULE_LIFECYCLE_SUPPLEMENT_SHA256 = "9498c5d5da38450ccf6098f9f954a43ac1169a02b20e55bd0ca3fb5f00023080";
    static final String DP12_CONTAINED_RETIREMENT_SUPPLEMENT_SHA256 = "bce8a545f687580f9fa19e59f299dea6988996abadb3c374785c78b0f7c037ea";
    static final String DP12_OWNER_FOREST_R3_SUPPLEMENT_SHA256 = "e9f76a7a08927a6d624e4ef2082d9b812f06173558739d77ff94d7bd02500c76";
    static final String DP12_TLS_SCOPE_CLOSURE_SUPPLEMENT_SHA256 = "146e7f0620cd50a96beca3b78e20a7d6c2deae09c81eca9971fcd34f4685c134";
    static final String DP12_TLS_WORKER_EXIT_SUPPLEMENT_SHA256 = "0fe2d7e2ad5ee9825b032290f1e381e191f6995fd7cf76c60289eb28d69486b4";
    static final String DP12_TLS_WORKER_EXIT_R2_SUPPLEMENT_SHA256 = "f35a539e056de9e3510c01391b5817f0901df46e41d04f418e70ea91d6fd28e8";
    static final String DP12_TLS_STORAGE_CUSTODY_SUPPLEMENT_SHA256 = "8997c4d15c536730211aff8eb164a963be5ceef753d74f2c1dbd9cbe1db3a7ff";
    static final String DP08_REFERENCE_STORAGE_CUSTODY_SUPPLEMENT_SHA256 = "499eba4b4408fdedd4624e4bf6eb66553f73760bdf387992573bcd87f2b55b9c";
    static final String DP12_OWNER_FOREST_R4_SUPPLEMENT_SHA256 = "8a4010d28d818928f13aa978d8b6b3eee91058a5bf9011c67b2614a34272e133";
    static final String DP12_PRIVATE_OWNER_PHI_SUPPLEMENT_SHA256 = "9770e97d7427dbb63829ba8c4b33c236bd6226d1fbe933c4d9516d65882c0e64";
    static final String DP12_ORDINARY_FRAME_BORROW_SUPPLEMENT_SHA256 = "f8e687a969bbe141a647f49483b90b419f5512f5c447f530d02bf59ab7529608";
    static final String DP12_REGISTERED_STORAGE_CUSTODY_SUPPLEMENT_SHA256 = "c868d6169478bde5b2a45dd8790437c1b2f5c193dbcfded9665dfff107a8e4aa";
    static final String DP12_ORDINARY_FRAME_COPY_SUPPLEMENT_SHA256 = "3bf76c6314940325d6b57f86f693ed136ded7df0e1d59104ec9769003df57dcb";
    static final String DP12_OWNER_FOREST_R2_SUPPLEMENT_SHA256 = "568e3c79c124a0774e7ab4b765eee243109f75c9ca60e2c58a0c11f6bfbd908d";
    static final String DP12_SCOPE_LEASE_RETIREMENT_SUPPLEMENT_SHA256 = "db2b1b107f2d6c049c9088fa3ba17053716779837f515cb2fc827a958014bacf";
    static final String DP12_OWNER_FOREST_SUPPLEMENT_SHA256 = "6ed5cca057898868126c27f0e91ecfec7b5e3c01cd86e22307512d3265ea48ac";
    static final String DP12_ACTOR_SERVICES_SUPPLEMENT_SHA256 = "a82292a40605ae97347395710286cf675a1c26eaa2d6ab86bcad5edc523cf6e0";
    static final String DP12_EXTERNAL_REGION_SUPPLEMENT_SHA256 = "913c185853ceb42d5442890c05f837f26c53a996871fb86e85acf5820e9accb9";
    static final String DP12_REGISTERED_STORAGE_CUSTODY_R2_SUPPLEMENT_SHA256 = "1d4a5126d5661d35288e6c28e386b998f62d225ab807ac28d98ae2904bac578a";
    static final String DP12_REGISTERED_STORAGE_CUSTODY_R3_SUPPLEMENT_SHA256 = "41894148fc142a796fa43f355037a7b3a43f253db00f47420117084076008f12";
    static final String DP12_NATIVE_CURSOR_ENTRY_SUPPLEMENT_SHA256 = "5ae963b9d9c77b28a94b8f60b4e0e13c1e3f069abe566a4a4ee59a87128aff10";
    static final String DP12_DYNAMIC_FRAME_LOAN_SUPPLEMENT_SHA256 = "b5bc2b791d5d9a077029ddcecbb8abf161b6c11c964df12c84b72e3a6331f24b";
    static final String DP12_SCOPED_FRAME_TRANSPORT_SUPPLEMENT_SHA256 = "bfa8d9c63e8ec8b0b008fc430c01dd47892350f61b0a2f51a24dd36e1b561df6";
    static final String DP12_NATIVE_CURSOR_ENTRY_R2_SUPPLEMENT_SHA256 = "6a063b2fc2515ff437a07640bfd42889081846ee23aaff43312a8d7b8040ebe3";
    static final String DP12_ORDINARY_VIEW_MOVE_SUPPLEMENT_SHA256 = "b884e685c228ada67db8ef515077c96f7db1b77a14948154ffabeac72a16c729";
    static final String DP12_ORDINARY_LOAN_ENTRY_SUPPLEMENT_SHA256 = "dee1587f93618b182cbbbd50d09abce029ce9b6aaf2a39b77e6f9405c5786842";
    static final String DP12_REGISTERED_STORAGE_CUSTODY_R4_SUPPLEMENT_SHA256 = "03386365862bca523b976b84f15c14978685e1546d023c3dfeebad9efe368a50";
    static final String DP12_PRIVATE_VIEW_LEASE_SUPPLEMENT_SHA256 = "71b93faed5a3e308c5c20bc59ccfeaa06b6f215abbf15e535d4ffde0124d4d2c";
    static final String DP12_ORDINARY_ESCAPE_SUPPLEMENT_SHA256 = "9863a2037817a541a066b25cdad5bc119a031e7102b724c91e523314a97b62c9";
    static final String DP12_PRIVATE_CARRIER_TRANSFER_SUPPLEMENT_SHA256 = "b52735ea3fd87c7d8f275926185d93440430e415c54e624cb223ce3a146a6396";
    static final String DP12_IMMUTABLE_LOAN_ENTRY_SUPPLEMENT_SHA256 = "ad6744d00256769aa83ddac878d834b78ba383d928938023793d5ec8fc51903d";
    static final String DP12_PRIVATE_RAW_BOUNDARY_SUPPLEMENT_SHA256 = "f716b3da2de6e48ff6236a80d1fe591212fb0e089fe69c89cb303f1b506466f0";
    static final String DP12_OWNER_FOREST_R5_SUPPLEMENT_SHA256 = "a1d604170a9429043e5fa2cb395ac1bdaceca4c383df7a9d64ab1cb70cd52e27";
    static final String DP12_AGGREGATE_SOURCE_ESCAPE_SUPPLEMENT_SHA256 = "0cdcc6d4dfb46430b147f6b392f7ff80fafce61513e00f487b1fa5869eb7136f";
    static final String DP12_DYNAMIC_LOAN_ENTRY_SUPPLEMENT_SHA256 = "b09ac8f2a6027f5d9f52faa88dda60af40ea4abd6714b44c56f53f487d0856a1";
    static final String DP12_OWNER_FOREST_R6_SUPPLEMENT_SHA256 = "90b582da7746612a0b1db6dd6691a5a0e044e29702ef472ed800694f80d8690a";
    static final String DP12_CAPABILITY_LOAN_SUPPLEMENT_SHA256 = "7bf831c1de85881e30d000705749f36e9cab1ebd31d26e90915b3ba03696ee90";
    static final String DP12_CAPABILITY_LOAN_GROUP_SUPPLEMENT_SHA256 = "45cd046d1f819f9ff4c5d810d4fc16b89f146e23d22a696bca5354f4803008c8";
    static final String DP12_OWNER_FOREST_R7_SUPPLEMENT_SHA256 = "2dba7cc290fbd0e833cfcb1bcd0d225ede6309b48f85a13b98dfb9b60062de7d";
    static final String DP12_OWNER_FOREST_R8_SUPPLEMENT_SHA256 = "8560dff25289612a8e9f7c2529d7352292f19612f7fb10ea4710248e15796c20";
    static final String DP12_REFERENCE_STATIC_ORDINARY_SUPPLEMENT_SHA256 = "0e61d0d9ed73a2d133aebb6a620ede212a727c606352afe971eee7dd80782ea0";
    static final String DP12_ACTOR_CARRIER_SUPPLEMENT_SHA256 = "5de91cd177cfa54b840fbab7f634976290dc2c2d1b454d8542e8a465403853c9";
    static final String DP12_ORDINARY_DESCENDANT_RETURN_SUPPLEMENT_SHA256 = "1fbadb94ddf3b41b15f928976515a62f5d91ce3f404c37e32289643cb7228d6b";
    static final String DP12_REFERENCE_OWNER_FOREST_SUPPLEMENT_SHA256 = "9172d57730ced461c2e84e8b0108b12e8c822791512372e15bfb6617bf04d882";
    static final String DP12_REFERENCE_OWNER_FOREST_R2_SUPPLEMENT_SHA256 = "716773c00ef088cf1dc821336a0e891bb6f2b804353f787ee90d37d07a35126e";
    static final String DP12_ACTOR_CAPABILITY_LOAN_SUPPLEMENT_SHA256 = "e80c0456cc8ad04011b2cbbc4b5fcd1d437bb78175997511d50b7c7129f1c330";
    static final String DP12_ACTOR_RESULT_ESCROW_SUPPLEMENT_SHA256 = "ed8df50465d470b0a45e39239e9c843daa3d413bdf9369645f6fb8bb6c20d965";
    static final String DP12_ACTOR_VALUE_SUPPLEMENT_SHA256 = "7f98edeb5c817abcc9cc0a8d4beccf1af6cdb413f8e2086c0830ef7f93460471";
    static final String DP12_ORDINARY_DECLARED_SOURCE_SUPPLEMENT_SHA256 = "3922cadc15c69a6323aea456525443faebdbb7c1f2e802ea214a20a77f8a7ffe";
    static final String DP12_STORED_CALL_LOAN_ESCAPE_SUPPLEMENT_SHA256 = "720fd96bfc0efb29da1f8588bb8f0e8a4a4f470089354a71a832763f0984b160";
    static final String DP12_ACTOR_ARGUMENT_BANK_SUPPLEMENT_SHA256 = "feb204e2469cc458b0841a8d0f851f4102f07ce9dc05158da1d2d8c222c3de27";
    static final String DP12_ACTOR_RESULT_CARRIER_SUPPLEMENT_SHA256 = "31f23518cb189731b17f027d3290c25f2ee7b6561186854bb0b88add673c7982";
    static final String DP12_IMMUTABLE_LOAN_ENTRY_R2_SUPPLEMENT_SHA256 = "773c1aa1553f40cf96bc92c781bd1273d12d050e2ce5023f040092123ec7e7c6";
    static final String DP12_ACTOR_TERMINAL_REGISTRY_SUPPLEMENT_SHA256 = "08de6c1e9955bac797db03a6a0fe50bbcf46a0ff428fbeae49ff5b4948021571";
    static final String DP12_OWNER_FOREST_TOP_ALIAS_SUPPLEMENT_SHA256 = "c1bd53290c3eef6c4d5f90483910a28bc4576f3d7f50930d2c1228227c7b51bf";
    static final String DP12_CONTAINED_RAW_SUPPLEMENT_SHA256 = "ca32479866a4bddeb358ec44deb53b1532c8b497f1fcd57345e313eea9486a07";
    static final String DP12_REFERENCE_BORROW_GROUP_SUPPLEMENT_SHA256 = "ffa5360829961ee2a4847ddbc7a841bbae19751b5901e3d0d7cd1f7e713e01a8";
    static final String DP12_ACTOR_ORDINARY_LOAN_SUPPLEMENT_SHA256 = "0a907444cfc525a2e4e82367f6a2e59d5709b52dddf98317ff382f6354ec3414";
    static final String DP12_DYNAMIC_ACTOR_READ_SUPPLEMENT_SHA256 = "ea384bef64726c76602b8b14fa844a632e4c13749dfab4ede8cece257b3defa4";
    static final String DP12_DYNAMIC_ACTOR_WRITE_SUPPLEMENT_SHA256 = "e633b58325e1eacf0185ff76873706ab9b810f29460d1d00812930e19e54e85a";
    static final String DP12_DETACHED_RESULT_SETTLEMENT_SUPPLEMENT_SHA256 = "f35dda604ed55ce56c6f17489eb92f3826a55c32367240211f5c007bf9271905";
    static final String DP12_REFERENCE_ACTOR_RESULT_SUPPLEMENT_SHA256 = "dcada678630722d164567d90c16716ae1035c1b3894ec4a7d278e516d331933d";
    static final String DP12_REGISTERED_BORROW_GROUP_SUPPLEMENT_SHA256 = "8f713c0a3f43f80be80c093eddf34a9f36fa47d18ebcc013d537acba5cf39d74";
    static final String DP12_DYNAMIC_CAPTURED_ACTOR_ESCAPE_SUPPLEMENT_SHA256 = "98ce73cbb279e07ea8c928c71cae9e0324ff0ea052cab917fb9a0619e3290355";
    static final String DP12_ACTOR_TERMINAL_PROJECTION_SUPPLEMENT_SHA256 = "99a93763ebd968d64cfde00f1631b08592697bfe2d8210cc2dd2b883d4cd3f8e";
    static final String DP12_ACTOR_TERMINAL_LAYOUT_REGISTRY_SUPPLEMENT_SHA256 = "8a3a6998b6a215b93bf8d6ca84909ca15f4348ce917f23a61af7109a7a426cc2";
    static final String DP12_NESTED_BORROW_GROUP_SUPPLEMENT_SHA256 = "9c714cc61c3c612a1a6d56e67d918993fbae7e75ccd4e047334c0a083e96e71b";
    static final String DP12_REFERENCE_ACTOR_HANDLE_PROJECTION_SUPPLEMENT_SHA256 = "fe3ddd187fc1c881f350aed9472ad15f864df7a95ab19eb46fcaa51e1936aa63";
    static final String DP12_REFERENCE_ACTOR_FAILURE_DIAGNOSTIC_SUPPLEMENT_SHA256 = "26cb1cd944ea7079c2e3c52b45787b18ad89d95b7fb169d28064ed0983aedb31";
    static final String DP12_REFERENCE_PRIVATE_BOUNDARY_CUSTODY_SUPPLEMENT_SHA256 = "aa28720d1420c3ad424f1ff103eeedd49cdf002876a4452697c0c92760f9283a";
    static final String DP12_FIXED_BORROW_GROUP_SUPPLEMENT_SHA256 = "b3039418f8ec3e359fdb552e94a20c323b91cc6b5862b4ede2727e3a2868749c";
    static final String DP12_DYNAMIC_ORDINARY_ELEMENT_CUSTODY_SUPPLEMENT_SHA256 = "942f6c23c660e3eb1a33133748fa95423e1640b131809ede7ead1a3bc24bcdbc";
    static final String DP12_AGGREGATE_SOURCE_ESCAPE_R2_SUPPLEMENT_SHA256 = "d27747a35e7a5f7bfac16342eab22d87c4cc984c2f9a856f433ef4a8ed67b746";
    static final String DP12_NATIVE_ACTOR_FAILURE_DIAGNOSTIC_SUPPLEMENT_SHA256 = "5c08ed469cc557ed4c6ea9b7a08b4d9f678b303f5496ad5bdb63bb29cac66b6e";
    static final String DP12_REFERENCE_FRAME_ACTOR_PREPARATION_SUPPLEMENT_SHA256 = "ac948e3086fffe843cc7878c9146bf49a526f3fe6fba2ea7ba33b12723e97bb2";
    static final String DP12_NATIVE_BORROWED_DYNAMIC_SPECIAL_READ_SUPPLEMENT_SHA256 = "667a2edbb468cb2a013a0de3a02bfb74bc9e5cbe2e4a6239ee4a5c8efdb5beb6";
    static final String DP12_NATIVE_ACTOR_RESULT_BORROW_GROUP_SUPPLEMENT_SHA256 = "96432ae773d53916e34a9194df7eaa6fa9e329ade99b0e86bf927004b5da7b65";
    static final String DP12_NATIVE_ACTOR_MIXED_BORROW_GROUP_SUPPLEMENT_SHA256 = "36a905765566523f14a2fbb0b081dc52bd40256d6848b306c0c6f0496c07ba2b";
    static final String DP12_REFERENCE_SUPERVISOR_ACTOR_HANDLE_CUSTODY_SUPPLEMENT_SHA256 = "2f1f71d041dd1002214badf261e38338c829de4a7b23d776ca327012f32fc459";
    static final String DP12_NESTED_READ_RETURN_BORROW_SUPPLEMENT_SHA256 = "b251c8862c2130e513bd4c318cc551a2b70235aeadd0d442b12f3f3989f1392d";
    static final String DP12_COMBINED_TERMINAL_GROUP_KERNEL_SUPPLEMENT_SHA256 = "8c8b7efbe99579de169632490abcf3149781a3c942f4001dffc6826e67b891fa";
    static final String DP12_COMBINED_TERMINAL_BORROW_GROUP_SUPPLEMENT_SHA256 = "a3dcaf610fba34ea6f9e7ca1ec81617976eda2880a49355f5a8b4d17a1f92fd9";
    static final String DP12_REFERENCE_SUPERVISOR_CAPABILITY_CUSTODY_SUPPLEMENT_SHA256 = "32fff1d6249be9586d588f5f7e7f0a95f8140d12207584abf5b9be34a757eecc";
    static final String DP12_REFERENCE_BOUNDARY_CAPACITY_SUPPLEMENT_SHA256 = "fe7d064ff0a4205fb669c2932c8a87acdde89bab800e704479f2e96355a43233";
    static final String DP12_BORROWED_ELEMENT_TYPED_STORE_SUPPLEMENT_SHA256 = "45a3e1280cfa761641068ee744ab5cbe39dbeb66cca7dc1f5c32c5401f4d336b";
    static final String DP12_PROJECTED_DYNAMIC_ELEMENT_COPY_READ_SUPPLEMENT_SHA256 = "f0f57272b14f56e00cc8ea1aaba3bc2da1dd18480257143a1a6c9a11e4782980";
    static final String DP12_PRIVATE_REGISTERED_MIXED_BORROW_SUPPLEMENT_SHA256 = "ea56af561e3b93988cf81e5142b1ba10eaa9e6a99106a60429acfd87001da827";
    static final String DP12_TERMINAL_METADATA_PREFIX_SUPPLEMENT_SHA256 = "6a66d5020abe0eb4eece5428948c72c9bc7c72c68fded9556c0dac17db304282";
    static final String DP12_SHARED_CONTROL_METADATA_RESIDENCY_SUPPLEMENT_SHA256 = "3f0bbf08423ca5e2dcaf2ba2e1942825e450c3b524190665984150f0d2b624a8";
    static final String DP12_CAPTURED_ORDINARY_BORROW_STORAGE_COPY_SUPPLEMENT_SHA256 = "d0f275696a0461e6719cf9631cc10eb1df1ac9216bfc7cbece134d2baf2bb3a7";
    static final String DP12_ALLOCATION_LEASE_INDEX_RESIDENCY_SUPPLEMENT_SHA256 = "7f12654960a2899a9fa4e300e4365b44ad4ce390fd41f016f219dd774f235562";
    static final String DP12_BORROWED_REGISTERED_PROJECTION_GUARD_SUPPLEMENT_SHA256 = "c4cf5fff8f493f5e8e2f6f619e065362a54ff874f8fbb22727e22b8ee517356f";
    static final String DP12_ACTOR_START_METADATA_PREFIX_SUPPLEMENT_SHA256 = "8c758bd515a0a08c34617dadabfded2a9e70a19004a6b339d67a2711097d86ec";
    static final String DP12_SCOPED_PRIVATE_REGISTERED_METADATA_PREFIX_SUPPLEMENT_SHA256 = "94d13935fac2b2c7f2b040ef546acbc50242d56070674b92daea1e809234488e";
    static final String DP12_PRIVATE_COMMON_SHARED_FRAME_SUPPLEMENT_SHA256 = "a640ad9d470543716bd21bc34cb4a5421e91c1c4c7d9f98fbc70514df8ded2b5";
    static final String DP12_DYNAMIC_CALL_HELD_PREFIX_SUPPLEMENT_SHA256 = "a2341aa8a86253ab9c507bc0d818814fc55a0415ac8b230cb1454f9351956870";
    static final String DP12_COMPLETE_PRIVATE_ARGUMENT_RESULT_SUPPLEMENT_SHA256 = "ec648fdd114613d02bd16cce67736d81f285b076bd8f644bb670887cbe888dec";
    static final String DP14_OBJECT_SYMBOL_DEFINITION_SUPPLEMENT_SHA256 = "8bd83e249e6a9a4f7eeaac8681307508d1e214271f891aad75f2d2868f7c2550";
    static final String DP15_PRIVATE_CALL_RECEIPT_SUPPLEMENT_SHA256 = "5129be25392a911a7aad97659960b89bf738133c662ca7dfb206816482a981a7";
    static final String DP15_SERVICE_TERMINAL_TRANSPORT_SUPPLEMENT_SHA256 = "f0c0214c05e9e129b52bde2243131faa6f940f446633b3008b912a0297a22aa7";
    static final String DP15_SERVICE_TERMINAL_RECEIPT_ROLES_SUPPLEMENT_SHA256 = "8b81f0d5dfe1b35d6208bbbc371a0244909aa31afac59c3bc6ae25462ee4f5a7";
    private static final String RESOURCE_PREFIX = "/aic/r8/";
    private static final int MAX_RESOURCE_BYTES = 134_217_728;

    enum Target {
        T_LX("T-LX"), T_LA("T-LA"), T_LR("T-LR"), T_WX("T-WX"),
        T_WA("T-WA"), T_MX("T-MX"), T_MA("T-MA");

        final String id;

        Target(String id) { this.id = id; }

        static Target from(String id) {
            for (Target target : values()) if (target.id.equals(id)) return target;
            throw new AicException("E_PROFILE_UNKNOWN", "Unregistered R8 target: " + id);
        }
    }

    enum Host {
        WINDOWS("H-WINDOWS-JDK17"), LINUX("H-LINUX-JDK17"), MACOS("H-MACOS-JDK17");

        final String id;

        Host(String id) { this.id = id; }

        static Host from(String id) {
            for (Host host : values()) if (host.id.equals(id)) return host;
            throw new AicException("E_PROFILE_UNKNOWN", "Unregistered R8 host: " + id);
        }

        static Host current() {
            if (Runtime.version().feature() != 17) {
                throw new AicException("E_PROFILE_UNKNOWN", "R8 requires a Java 17 host");
            }
            String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
            if (os.startsWith("windows")) return WINDOWS;
            if (os.equals("linux")) return LINUX;
            if (os.equals("mac os x") || os.equals("darwin")) return MACOS;
            throw new AicException("E_PROFILE_UNKNOWN", "Unsupported Java 17 host OS: " + os);
        }
    }

    enum Format {
        CANONICAL("AIC/1.0", "AIC", "1.0"), COMPACT("AIC-K/1.0-candidate.1", "AIC-K", "1.0-candidate.1");

        final String id, wireName, wireVersion;

        Format(String id, String wireName, String wireVersion) {
            this.id = id;
            this.wireName = wireName;
            this.wireVersion = wireVersion;
        }

        static Format from(String id) {
            for (Format format : values()) if (format.id.equals(id)) return format;
            throw new AicException("E_PROFILE_UNKNOWN", "Unregistered R8 format: " + id);
        }
    }

    enum ArtifactKind {
        OBJECT("object"), EXE("exe"), STATIC_LIBRARY("static-lib"), SHARED_LIBRARY("shared-lib");

        final String wire;

        ArtifactKind(String wire) { this.wire = wire; }

        static ArtifactKind from(String wire) {
            for (ArtifactKind kind : values()) if (kind.wire.equals(wire)) return kind;
            throw new AicException("E_PROFILE_UNKNOWN", "Unregistered R8 artifact: " + wire);
        }
    }

    enum Operation { COMPILE, RUN, INSPECT, VERIFY }
    enum ModelPhase { INTAKE, GENERATE, EDIT, REPAIR }
    enum Stage {
        REQUEST_CHECK, AUTHORIZATION, MODEL_PREPARE, MODEL_INVOKE, EXTRACT,
        PARSE_VALIDATE, EDIT_CHECK, LOWER, ENCODE, OBJECT_WRITE, LINK, EXECUTE,
        VERIFY, RESULT_COMMIT
    }
    enum ResultStatus {
        COMPILED, EXECUTED, VERIFIED_WITHIN_SCOPE, INSPECTED, FAILED_REQUIREMENT,
        FAILED_SEMANTIC, REJECTED, UNSUPPORTED, BLOCKED, INCONCLUSIVE, UNKNOWN,
        TIMEOUT, CONFLICT, FAILED_EXECUTION, FAILED_BUILD, INVALID_USAGE
    }
    enum RouteMode { DIRECT, LOWERED, RUNTIME }

    record TargetProfile(Target target, String version, String os, String architecture,
                         String abi, String objectFormat, Set<String> requiredFeatures,
                         Map<String,Object> definition, Map<String,Object> designBinding) {}
    record HostProfile(Host host, String version, Map<String,Object> definition,
                       Map<String,Object> designBinding) {}
    record Route(String opcode, Target target, RouteMode mode, Map<String,Object> binding) {}
    record Capability(String id, boolean mandatory, String typeKind, Set<String> opcodes,
                      Map<Target,Map<String,Route>> routes,
                      Map<Target,Map<String,Object>> typeRoutes) {}

    private final Map<String,String> assetHashes;
    private final Map<Target,TargetProfile> targets;
    private final Map<Host,HostProfile> hosts;
    private final Map<String,Capability> capabilities;
    private final Map<String,Capability> opcodeCapabilities;
    private final Map<String,Capability> typeCapabilities;

    /** Read the exact handoff and supplement registry from packaged or build-staging bytes. */
    static Map<String,String> loadAssetHashes(java.util.function.Function<String,byte[]> source) {
        byte[] handoff = source.apply("DesignHandoff.json");
        requireHash(handoff, HANDOFF_SHA256, "DesignHandoff");
        Map<String,Object> handoffDto = Json.object(Json.parse(handoff));
        require("AIC.DesignHandoff/1".equals(handoffDto.get("schema"))
                && "DESIGN_FROZEN".equals(handoffDto.get("state")), "Invalid design handoff identity");
        Map<String,Object> manifestReference = Json.object(handoffDto.get("design_asset_manifest"));
        byte[] manifestBytes = source.apply("DesignAssetManifest.jsonl");
        requireHash(manifestBytes, Json.text(manifestReference.get("sha256")), "design asset manifest");
        Map<String,String> hashes = new LinkedHashMap<>();
        for (Map<String,Object> row : jsonLines(manifestBytes)) {
            Map<String,Object> reference = Json.object(row.get("ref"));
            String path = Json.text(reference.get("path"));
            String hash = Json.text(reference.get("sha256"));
            require(path.startsWith("docs/r8-design/") && hash.matches("[0-9a-f]{64}"), "Invalid manifest entry");
            require(hashes.putIfAbsent(path.substring("docs/r8-design/".length()), hash) == null,
                    "Duplicate design asset: " + path);
        }
        byte[] supplement=source.apply("DP07_DesignEvidenceSupplement.json");
        requireHash(supplement,DP07_EVIDENCE_SUPPLEMENT_SHA256,"DP07 evidence supplement");
        Map<String,Object> evidenceSupplement=object(Json.parse(supplement));
        require("AIC.DesignEvidenceSupplement/1".equals(evidenceSupplement.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(evidenceSupplement.get("basis_handoff_sha256")),"Invalid supplemental design evidence identity");
        Map<String,Object> prior=object(evidenceSupplement.get("original_schema")),replacement=object(evidenceSupplement.get("new_schema"));
        require("docs/r8-design/DP07_FinalLayoutArtifacts.schema.json".equals(prior.get("path"))&&prior.get("sha256").equals(hashes.get("DP07_FinalLayoutArtifacts.schema.json")),"Supplemental evidence basis mismatch");
        require("docs/r8-design/DP07_FinalLayoutArtifacts.r2.schema.json".equals(replacement.get("path")),"Supplemental evidence schema path differs");
        String replacementHash=Json.text(replacement.get("sha256"));require(replacementHash.matches("[0-9a-f]{64}"),"Supplemental evidence schema digest absent");
        require(hashes.putIfAbsent("DP07_FinalLayoutArtifacts.r2.schema.json",replacementHash)==null,"Duplicate supplemental schema");
        require(hashes.putIfAbsent("DP07_DesignEvidenceSupplement.json",DP07_EVIDENCE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence");
        byte[] ledgerSupplement=source.apply("DP08_NativeLedgerDescriptorSupplement.json");
        requireHash(ledgerSupplement,DP08_LEDGER_SUPPLEMENT_SHA256,"DP08 ledger descriptor supplement");
        Map<String,Object> ledgerCorrection=object(Json.parse(ledgerSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(ledgerCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(ledgerCorrection.get("basis_handoff_sha256")),"Invalid supplemental ledger identity");
        for(Object raw:Json.array(ledgerCorrection.get("original_refs"))){
            Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental ledger design basis mismatch");
        }
        require(hashes.putIfAbsent("DP08_NativeLedgerDescriptorSupplement.json",DP08_LEDGER_SUPPLEMENT_SHA256)==null,"Duplicate supplemental ledger evidence");
        byte[] occurrenceSupplement=source.apply("DP12_NativeOccurrenceRecordSupplement.json");
        requireHash(occurrenceSupplement,DP12_OCCURRENCE_SUPPLEMENT_SHA256,"DP12 positive occurrence geometry supplement");
        Map<String,Object> occurrenceCorrection=object(Json.parse(occurrenceSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(occurrenceCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(occurrenceCorrection.get("basis_handoff_sha256")),"Invalid supplemental occurrence identity");
        for(Object raw:Json.array(occurrenceCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental occurrence basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeOccurrenceRecordSupplement.json",DP12_OCCURRENCE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental occurrence evidence");
        byte[] pathSupplement=source.apply("DP08_NativeReferencePathSupplement.json");
        requireHash(pathSupplement,DP08_REFERENCE_PATH_SUPPLEMENT_SHA256,"DP08 reference path association supplement");
        Map<String,Object> pathCorrection=object(Json.parse(pathSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(pathCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(pathCorrection.get("basis_handoff_sha256")),"Invalid supplemental reference path identity");
        for(Object raw:Json.array(pathCorrection.get("source_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental path association basis mismatch");}
        require(hashes.putIfAbsent("DP08_NativeReferencePathSupplement.json",DP08_REFERENCE_PATH_SUPPLEMENT_SHA256)==null,"Duplicate supplemental reference path evidence");
        byte[] actorSupplement=source.apply("DP12_NativeActorOutcomeBindingsSupplement.json");
        requireHash(actorSupplement,DP12_ACTOR_OUTCOME_SUPPLEMENT_SHA256,"DP12 native actor and observation binding supplement");
        Map<String,Object> actorCorrection=object(Json.parse(actorSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(actorCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorCorrection.get("basis_handoff_sha256")),"Invalid supplemental actor binding identity");
        for(Object raw:Json.array(actorCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental actor binding basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeActorOutcomeBindingsSupplement.json",DP12_ACTOR_OUTCOME_SUPPLEMENT_SHA256)==null,"Duplicate supplemental actor binding evidence");
        byte[] arenaSupplement=source.apply("DP12_NativeArenaBindingSupplement.json");
        requireHash(arenaSupplement,DP12_ARENA_BINDING_SUPPLEMENT_SHA256,"DP12 native arena binding supplement");
        Map<String,Object> arenaCorrection=object(Json.parse(arenaSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(arenaCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(arenaCorrection.get("basis_handoff_sha256")),"Invalid supplemental arena binding identity");
        for(Object raw:Json.array(arenaCorrection.get("source_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental arena binding basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeArenaBindingSupplement.json",DP12_ARENA_BINDING_SUPPLEMENT_SHA256)==null,"Duplicate supplemental arena binding evidence");
        byte[] callSupplement=source.apply("DP09_PrivateFunctionPlanSupplement.json");
        requireHash(callSupplement,DP09_PRIVATE_FUNCTION_SUPPLEMENT_SHA256,"DP09 typed private function plan and completion packet supplement");
        Map<String,Object> callCorrection=object(Json.parse(callSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(callCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(callCorrection.get("basis_handoff_sha256")),"Invalid supplemental private call identity");
        for(Object raw:Json.array(callCorrection.get("source_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental private call basis mismatch");}
        require(hashes.putIfAbsent("DP09_PrivateFunctionPlanSupplement.json",DP09_PRIVATE_FUNCTION_SUPPLEMENT_SHA256)==null,"Duplicate supplemental private call evidence");
        byte[] atomicSupplement=source.apply("DP12_NativeAtomicObservationSupplement.json");
        requireHash(atomicSupplement,DP12_ATOMIC_OBSERVATION_SUPPLEMENT_SHA256,"DP12 native atomic observation supplement");
        Map<String,Object> atomicCorrection=object(Json.parse(atomicSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(atomicCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(atomicCorrection.get("basis_handoff_sha256")),"Invalid supplemental native atomic observation identity");
        for(Object raw:Json.array(atomicCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental atomic observation basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeAtomicObservationSupplement.json",DP12_ATOMIC_OBSERVATION_SUPPLEMENT_SHA256)==null,"Duplicate supplemental atomic observation evidence");
        byte[] rawSupplement=source.apply("DP12_NativeRawBindingSupplement.json");
        requireHash(rawSupplement,DP12_RAW_BINDING_SUPPLEMENT_SHA256,"DP12 native raw binding supplement");
        Map<String,Object> rawCorrection=object(Json.parse(rawSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(rawCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(rawCorrection.get("basis_handoff_sha256")),"Invalid supplemental native raw identity");
        for(Object raw:Json.array(rawCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental native raw basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeRawBindingSupplement.json",DP12_RAW_BINDING_SUPPLEMENT_SHA256)==null,"Duplicate supplemental native raw binding");
        byte[] syncSupplement=source.apply("DP12_NativeSynchronizationSupplement.json");
        requireHash(syncSupplement,DP12_SYNC_SUPPLEMENT_SHA256,"DP12 native synchronization supplement");
        Map<String,Object> syncCorrection=object(Json.parse(syncSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(syncCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(syncCorrection.get("basis_handoff_sha256")),"Invalid supplemental native synchronization identity");
        for(Object raw:Json.array(syncCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental native synchronization basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeSynchronizationSupplement.json",DP12_SYNC_SUPPLEMENT_SHA256)==null,"Duplicate supplemental native synchronization geometry");
        byte[] regionSupplement=source.apply("DP12_NativeExternalRegionSupplement.json");
        requireHash(regionSupplement,DP12_EXTERNAL_REGION_SUPPLEMENT_SHA256,"DP12 native external region supplement");
        Map<String,Object> regionCorrection=object(Json.parse(regionSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(regionCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(regionCorrection.get("basis_handoff_sha256")),"Invalid supplemental native external region identity");
        for(Object raw:Json.array(regionCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental native external region basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeExternalRegionSupplement.json",DP12_EXTERNAL_REGION_SUPPLEMENT_SHA256)==null,"Duplicate supplemental native external region registry");
        byte[] actorServicesSupplement=source.apply("DP12_NativeActorServicesSupplement.json");
        requireHash(actorServicesSupplement,DP12_ACTOR_SERVICES_SUPPLEMENT_SHA256,"DP12 native actor services supplement");
        Map<String,Object> actorServicesCorrection=object(Json.parse(actorServicesSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(actorServicesCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorServicesCorrection.get("basis_handoff_sha256")),"Invalid supplemental native actor services identity");
        for(Object raw:Json.array(actorServicesCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental native actor services basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeActorServicesSupplement.json",DP12_ACTOR_SERVICES_SUPPLEMENT_SHA256)==null,"Duplicate supplemental native actor service registry");
        byte[] ownerForestSupplement=source.apply("DP12_NativeOwnershipForestAndShareSupplement.json");
        requireHash(ownerForestSupplement,DP12_OWNER_FOREST_SUPPLEMENT_SHA256,"DP12 native ownership forest and share supplement");
        Map<String,Object> ownerForestCorrection=object(Json.parse(ownerForestSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(ownerForestCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(ownerForestCorrection.get("basis_handoff_sha256")),"Invalid supplemental native ownership forest identity");
        for(Object raw:Json.array(ownerForestCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental native ownership forest basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeOwnershipForestAndShareSupplement.json",DP12_OWNER_FOREST_SUPPLEMENT_SHA256)==null,"Duplicate supplemental native ownership forest registry");
        byte[] forestR2=source.apply("DP12_NativeOwnershipForestAndShareSupplement_r2.json");
        requireHash(forestR2,DP12_OWNER_FOREST_R2_SUPPLEMENT_SHA256,"DP12 native ownership forest and share successor");
        Map<String,Object> forestR2Correction=object(Json.parse(forestR2));
        require("AIC.DesignEvidenceSupplement/1".equals(forestR2Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(forestR2Correction.get("basis_handoff_sha256")),"Invalid supplemental forest successor identity");
        for(Object raw:Json.array(forestR2Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental forest successor basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeOwnershipForestAndShareSupplement_r2.json",DP12_OWNER_FOREST_R2_SUPPLEMENT_SHA256)==null,"Duplicate supplemental forest successor");
        byte[] containedRetirementSupplement=source.apply("DP12_NativeContainedRetirementSupplement.json");
        requireHash(containedRetirementSupplement,DP12_CONTAINED_RETIREMENT_SUPPLEMENT_SHA256,"DP12 native contained retirement supplement");
        Map<String,Object> containedRetirementCorrection=object(Json.parse(containedRetirementSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(containedRetirementCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(containedRetirementCorrection.get("basis_handoff_sha256")),"Invalid supplemental contained retirement identity");
        for(Object raw:Json.array(containedRetirementCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental contained retirement basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeContainedRetirementSupplement.json",DP12_CONTAINED_RETIREMENT_SUPPLEMENT_SHA256)==null,"Duplicate supplemental contained retirement geometry");
        byte[] moduleLifecycleSupplement=source.apply("DP12_NativeModuleLifecycleSupplement.json");
        requireHash(moduleLifecycleSupplement,DP12_MODULE_LIFECYCLE_SUPPLEMENT_SHA256,"DP12 native module lifecycle supplement");
        Map<String,Object> moduleLifecycleCorrection=object(Json.parse(moduleLifecycleSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(moduleLifecycleCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(moduleLifecycleCorrection.get("basis_handoff_sha256")),"Invalid supplemental module lifecycle identity");
        for(Object raw:Json.array(moduleLifecycleCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental module lifecycle basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeModuleLifecycleSupplement.json",DP12_MODULE_LIFECYCLE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental module lifecycle registry");
        byte[] partialDiscardSupplement=source.apply("DP12_NativePartialDynamicDiscardSupplement.json");
        requireHash(partialDiscardSupplement,DP12_PARTIAL_DYNAMIC_DISCARD_SUPPLEMENT_SHA256,"DP12 native partial dynamic discard supplement");
        Map<String,Object> partialDiscardCorrection=object(Json.parse(partialDiscardSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(partialDiscardCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(partialDiscardCorrection.get("basis_handoff_sha256")),"Invalid supplemental partial dynamic discard identity");
        for(Object raw:Json.array(partialDiscardCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));
            require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental partial dynamic discard basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativePartialDynamicDiscardSupplement.json",DP12_PARTIAL_DYNAMIC_DISCARD_SUPPLEMENT_SHA256)==null,"Duplicate supplemental partial dynamic discard geometry");
        byte[] scopeLeaseSupplement=source.apply("DP12_NativeScopeAndLeaseRetirementSupplement.json");
        requireHash(scopeLeaseSupplement,DP12_SCOPE_LEASE_RETIREMENT_SUPPLEMENT_SHA256,"DP12 native scope and lease retirement supplement");
        Map<String,Object> scopeLeaseCorrection=object(Json.parse(scopeLeaseSupplement));
        require("AIC.DesignEvidenceSupplement/1".equals(scopeLeaseCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(scopeLeaseCorrection.get("basis_handoff_sha256")),"Invalid supplemental scope lease retirement identity");
        for(Object raw:Json.array(scopeLeaseCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental scope lease retirement basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeScopeAndLeaseRetirementSupplement.json",DP12_SCOPE_LEASE_RETIREMENT_SUPPLEMENT_SHA256)==null,"Duplicate supplemental scope lease retirement geometry");
        byte[] forestR3=source.apply("DP12_NativeOwnershipForestAndShareSupplement_r3.json");
        requireHash(forestR3,DP12_OWNER_FOREST_R3_SUPPLEMENT_SHA256,"DP12_NativeOwnershipForestAndShareSupplement_r3.json");
        Map<String,Object> forestR3Correction=object(Json.parse(forestR3));
        require("AIC.DesignEvidenceSupplement/1".equals(forestR3Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(forestR3Correction.get("basis_handoff_sha256")),"Invalid supplemental forestR3 identity");
        for(Object raw:Json.array(forestR3Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental forestR3 basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeOwnershipForestAndShareSupplement_r3.json",DP12_OWNER_FOREST_R3_SUPPLEMENT_SHA256)==null,"Duplicate supplemental forestR3 geometry");
        byte[] tlsScope=source.apply("DP12_NativeTlsProtectedAndScopeClosureSupplement.json");
        requireHash(tlsScope,DP12_TLS_SCOPE_CLOSURE_SUPPLEMENT_SHA256,"DP12_NativeTlsProtectedAndScopeClosureSupplement.json");
        Map<String,Object> tlsScopeCorrection=object(Json.parse(tlsScope));
        require("AIC.DesignEvidenceSupplement/1".equals(tlsScopeCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(tlsScopeCorrection.get("basis_handoff_sha256")),"Invalid supplemental tlsScope identity");
        for(Object raw:Json.array(tlsScopeCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental tlsScope basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeTlsProtectedAndScopeClosureSupplement.json",DP12_TLS_SCOPE_CLOSURE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental tlsScope geometry");
        byte[] tlsWorker=source.apply("DP12_NativeTlsWorkerExitSupplement.json");
        requireHash(tlsWorker,DP12_TLS_WORKER_EXIT_SUPPLEMENT_SHA256,"DP12_NativeTlsWorkerExitSupplement.json");
        Map<String,Object> tlsWorkerCorrection=object(Json.parse(tlsWorker));
        require("AIC.DesignEvidenceSupplement/1".equals(tlsWorkerCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(tlsWorkerCorrection.get("basis_handoff_sha256")),"Invalid supplemental tlsWorker identity");
        for(Object raw:Json.array(tlsWorkerCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental tlsWorker basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeTlsWorkerExitSupplement.json",DP12_TLS_WORKER_EXIT_SUPPLEMENT_SHA256)==null,"Duplicate supplemental tlsWorker geometry");
        byte[] tlsWorkerR2=source.apply("DP12_NativeTlsWorkerExitSupplement_r2.json");
        requireHash(tlsWorkerR2,DP12_TLS_WORKER_EXIT_R2_SUPPLEMENT_SHA256,"DP12_NativeTlsWorkerExitSupplement_r2.json");
        Map<String,Object> tlsWorkerR2Correction=object(Json.parse(tlsWorkerR2));
        require("AIC.DesignEvidenceSupplement/1".equals(tlsWorkerR2Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(tlsWorkerR2Correction.get("basis_handoff_sha256")),"Invalid supplemental tlsWorkerR2 identity");
        for(Object raw:Json.array(tlsWorkerR2Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental tlsWorkerR2 basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeTlsWorkerExitSupplement_r2.json",DP12_TLS_WORKER_EXIT_R2_SUPPLEMENT_SHA256)==null,"Duplicate supplemental tlsWorkerR2 geometry");
        byte[] tlsCustody=source.apply("DP12_NativeTlsStorageCustodySupplement.json");
        requireHash(tlsCustody,DP12_TLS_STORAGE_CUSTODY_SUPPLEMENT_SHA256,"DP12 native TLS storage custody supplement");
        Map<String,Object> tlsCustodyCorrection=object(Json.parse(tlsCustody));
        require("AIC.DesignEvidenceSupplement/1".equals(tlsCustodyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(tlsCustodyCorrection.get("basis_handoff_sha256")),"Invalid supplemental TLS storage custody identity");
        for(Object raw:Json.array(tlsCustodyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental TLS storage custody basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeTlsStorageCustodySupplement.json",DP12_TLS_STORAGE_CUSTODY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental TLS storage custody");
        byte[] referenceCustody=source.apply("DP08_ReferenceRegisteredStorageCustodySupplement.json");
        requireHash(referenceCustody,DP08_REFERENCE_STORAGE_CUSTODY_SUPPLEMENT_SHA256,"DP08 reference registered storage custody supplement");
        Map<String,Object> referenceCustodyCorrection=object(Json.parse(referenceCustody));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceCustodyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceCustodyCorrection.get("basis_handoff_sha256")),"Invalid supplemental reference storage custody identity");
        for(Object raw:Json.array(referenceCustodyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental reference storage custody basis mismatch");}
        require(hashes.putIfAbsent("DP08_ReferenceRegisteredStorageCustodySupplement.json",DP08_REFERENCE_STORAGE_CUSTODY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental reference storage custody");
        byte[] forestR4=source.apply("DP12_NativeOwnershipForestAndShareSupplement_r4.json");
        requireHash(forestR4,DP12_OWNER_FOREST_R4_SUPPLEMENT_SHA256,"DP12 native grouped ownership forest supplement");
        Map<String,Object> forestR4Correction=object(Json.parse(forestR4));
        require("AIC.DesignEvidenceSupplement/1".equals(forestR4Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(forestR4Correction.get("basis_handoff_sha256")),"Invalid supplemental forestR4 identity");
        for(Object raw:Json.array(forestR4Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental forestR4 basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeOwnershipForestAndShareSupplement_r4.json",DP12_OWNER_FOREST_R4_SUPPLEMENT_SHA256)==null,"Duplicate supplemental forestR4 geometry");
        byte[] privateOwnerPhi=source.apply("DP12_NativePrivateOwnerAndPhiSupplement.json");
        requireHash(privateOwnerPhi,DP12_PRIVATE_OWNER_PHI_SUPPLEMENT_SHA256,"DP12 private owner forest and Phi supplement");
        Map<String,Object> privateOwnerPhiCorrection=object(Json.parse(privateOwnerPhi));
        require("AIC.DesignEvidenceSupplement/1".equals(privateOwnerPhiCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(privateOwnerPhiCorrection.get("basis_handoff_sha256")),"Invalid supplemental private owner Phi identity");
        for(Object raw:Json.array(privateOwnerPhiCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental private owner Phi basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativePrivateOwnerAndPhiSupplement.json",DP12_PRIVATE_OWNER_PHI_SUPPLEMENT_SHA256)==null,"Duplicate supplemental private owner Phi");
        byte[] ordinaryBorrow=source.apply("DP12_NativeOrdinaryFrameBorrowSupplement.json");
        requireHash(ordinaryBorrow,DP12_ORDINARY_FRAME_BORROW_SUPPLEMENT_SHA256,"DP12 ordinary private frame borrow supplement");
        Map<String,Object> ordinaryBorrowCorrection=object(Json.parse(ordinaryBorrow));
        require("AIC.DesignEvidenceSupplement/1".equals(ordinaryBorrowCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(ordinaryBorrowCorrection.get("basis_handoff_sha256")),"Invalid supplemental ordinary frame borrow identity");
        for(Object raw:Json.array(ordinaryBorrowCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental ordinary frame borrow basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeOrdinaryFrameBorrowSupplement.json",DP12_ORDINARY_FRAME_BORROW_SUPPLEMENT_SHA256)==null,"Duplicate supplemental ordinary frame borrow");
        byte[] registeredCustody=source.apply("DP12_NativeRegisteredStorageCustodySupplement.json");
        requireHash(registeredCustody,DP12_REGISTERED_STORAGE_CUSTODY_SUPPLEMENT_SHA256,"DP12 registered storage custody supplement");
        Map<String,Object> registeredCustodyCorrection=object(Json.parse(registeredCustody));
        require("AIC.DesignEvidenceSupplement/1".equals(registeredCustodyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(registeredCustodyCorrection.get("basis_handoff_sha256")),"Invalid supplemental registered storage custody identity");
        for(Object raw:Json.array(registeredCustodyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental registered storage custody basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeRegisteredStorageCustodySupplement.json",DP12_REGISTERED_STORAGE_CUSTODY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental registered storage custody");
        byte[] ordinaryCopy=source.apply("DP12_NativeOrdinaryFrameCopySupplement.json");
        requireHash(ordinaryCopy,DP12_ORDINARY_FRAME_COPY_SUPPLEMENT_SHA256,"DP12 ordinary private frame copy supplement");
        Map<String,Object> ordinaryCopyCorrection=object(Json.parse(ordinaryCopy));
        // The four exact, hash-pinned construction supplements below contain a transcription
        // error in the original handoff digest. Their own byte pins and original-ref checks
        // identify the adopted construction evidence without rewriting historical assets.
        require("AIC.DesignEvidenceSupplement/1".equals(ordinaryCopyCorrection.get("schema"))&&"563c9ac3a3e395984fb86545ebbe57a7b74fe4ff794d8031d2e502546ae6140".equals(ordinaryCopyCorrection.get("basis_handoff_sha256")),"Invalid supplemental ordinary frame copy identity");
        for(Object raw:Json.array(ordinaryCopyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental ordinary frame copy basis mismatch");}
        require(hashes.putIfAbsent("DP12_NativeOrdinaryFrameCopySupplement.json",DP12_ORDINARY_FRAME_COPY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental ordinary frame copy");
        byte[] registeredCustodyR2=source.apply("DP12_NativeRegisteredStorageCustodySupplement_r2.json");
        requireHash(registeredCustodyR2,DP12_REGISTERED_STORAGE_CUSTODY_R2_SUPPLEMENT_SHA256,"DP12_NativeRegisteredStorageCustodySupplement_r2.json");
        Map<String,Object> registeredCustodyR2Correction=object(Json.parse(registeredCustodyR2));
        require("AIC.DesignEvidenceSupplement/1".equals(registeredCustodyR2Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(registeredCustodyR2Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeRegisteredStorageCustodySupplement_r2.json");
        for(Object raw:Json.array(registeredCustodyR2Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeRegisteredStorageCustodySupplement_r2.json");}
        require(hashes.putIfAbsent("DP12_NativeRegisteredStorageCustodySupplement_r2.json",DP12_REGISTERED_STORAGE_CUSTODY_R2_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeRegisteredStorageCustodySupplement_r2.json");
        byte[] registeredCustodyR3=source.apply("DP12_NativeRegisteredStorageCustodySupplement_r3.json");
        requireHash(registeredCustodyR3,DP12_REGISTERED_STORAGE_CUSTODY_R3_SUPPLEMENT_SHA256,"DP12_NativeRegisteredStorageCustodySupplement_r3.json");
        Map<String,Object> registeredCustodyR3Correction=object(Json.parse(registeredCustodyR3));
        require("AIC.DesignEvidenceSupplement/1".equals(registeredCustodyR3Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(registeredCustodyR3Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeRegisteredStorageCustodySupplement_r3.json");
        for(Object raw:Json.array(registeredCustodyR3Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeRegisteredStorageCustodySupplement_r3.json");}
        require(hashes.putIfAbsent("DP12_NativeRegisteredStorageCustodySupplement_r3.json",DP12_REGISTERED_STORAGE_CUSTODY_R3_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeRegisteredStorageCustodySupplement_r3.json");
        byte[] cursorEntry=source.apply("DP12_NativeCursorEntrySupplement.json");
        requireHash(cursorEntry,DP12_NATIVE_CURSOR_ENTRY_SUPPLEMENT_SHA256,"DP12_NativeCursorEntrySupplement.json");
        Map<String,Object> cursorEntryCorrection=object(Json.parse(cursorEntry));
        require("AIC.DesignEvidenceSupplement/1".equals(cursorEntryCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(cursorEntryCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeCursorEntrySupplement.json");
        for(Object raw:Json.array(cursorEntryCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeCursorEntrySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeCursorEntrySupplement.json",DP12_NATIVE_CURSOR_ENTRY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeCursorEntrySupplement.json");
        byte[] dynamicFrameLoan=source.apply("DP12_NativeDynamicFrameLoanSupplement.json");
        requireHash(dynamicFrameLoan,DP12_DYNAMIC_FRAME_LOAN_SUPPLEMENT_SHA256,"DP12_NativeDynamicFrameLoanSupplement.json");
        Map<String,Object> dynamicFrameLoanCorrection=object(Json.parse(dynamicFrameLoan));
        require("AIC.DesignEvidenceSupplement/1".equals(dynamicFrameLoanCorrection.get("schema"))&&"563c9ac3a3e395984fb86545ebae57a7b74fe4ff794d8031d2e502546ae6140".equals(dynamicFrameLoanCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeDynamicFrameLoanSupplement.json");
        for(Object raw:Json.array(dynamicFrameLoanCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeDynamicFrameLoanSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeDynamicFrameLoanSupplement.json",DP12_DYNAMIC_FRAME_LOAN_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeDynamicFrameLoanSupplement.json");
        byte[] scopedFrameTransport=source.apply("DP12_NativeScopedFrameTransportSupplement.json");
        requireHash(scopedFrameTransport,DP12_SCOPED_FRAME_TRANSPORT_SUPPLEMENT_SHA256,"DP12_NativeScopedFrameTransportSupplement.json");
        Map<String,Object> scopedFrameTransportCorrection=object(Json.parse(scopedFrameTransport));
        require("AIC.DesignEvidenceSupplement/1".equals(scopedFrameTransportCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(scopedFrameTransportCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeScopedFrameTransportSupplement.json");
        for(Object raw:Json.array(scopedFrameTransportCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeScopedFrameTransportSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeScopedFrameTransportSupplement.json",DP12_SCOPED_FRAME_TRANSPORT_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeScopedFrameTransportSupplement.json");
        byte[] cursorR2=source.apply("DP12_NativeCursorEntrySupplement_r2.json");
        requireHash(cursorR2,DP12_NATIVE_CURSOR_ENTRY_R2_SUPPLEMENT_SHA256,"DP12_NativeCursorEntrySupplement_r2.json");
        Map<String,Object> cursorR2Correction=object(Json.parse(cursorR2));
        require("AIC.DesignEvidenceSupplement/1".equals(cursorR2Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(cursorR2Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeCursorEntrySupplement_r2.json");
        for(Object raw:Json.array(cursorR2Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeCursorEntrySupplement_r2.json");}
        require(hashes.putIfAbsent("DP12_NativeCursorEntrySupplement_r2.json",DP12_NATIVE_CURSOR_ENTRY_R2_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeCursorEntrySupplement_r2.json");
        byte[] ordinaryViewMove=source.apply("DP12_NativeOrdinaryViewMoveAndLeaseClosureSupplement.json");
        requireHash(ordinaryViewMove,DP12_ORDINARY_VIEW_MOVE_SUPPLEMENT_SHA256,"DP12_NativeOrdinaryViewMoveAndLeaseClosureSupplement.json");
        Map<String,Object> ordinaryViewMoveCorrection=object(Json.parse(ordinaryViewMove));
        require("AIC.DesignEvidenceSupplement/1".equals(ordinaryViewMoveCorrection.get("schema"))&&"563c9ac3a3e395984fb86545ebae57a7b74fe4ff794d8031d2e502546ae6140".equals(ordinaryViewMoveCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOrdinaryViewMoveAndLeaseClosureSupplement.json");
        for(Object raw:Json.array(ordinaryViewMoveCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOrdinaryViewMoveAndLeaseClosureSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeOrdinaryViewMoveAndLeaseClosureSupplement.json",DP12_ORDINARY_VIEW_MOVE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOrdinaryViewMoveAndLeaseClosureSupplement.json");
        byte[] ordinaryLoanEntry=source.apply("DP12_NativeOrdinaryLoanEntryReceiptSupplement.json");
        requireHash(ordinaryLoanEntry,DP12_ORDINARY_LOAN_ENTRY_SUPPLEMENT_SHA256,"DP12_NativeOrdinaryLoanEntryReceiptSupplement.json");
        Map<String,Object> ordinaryLoanEntryCorrection=object(Json.parse(ordinaryLoanEntry));
        require("AIC.DesignEvidenceSupplement/1".equals(ordinaryLoanEntryCorrection.get("schema"))&&"563c9ac3a3e395984fb86545ebae57a7b74fe4ff794d8031d2e502546ae6140".equals(ordinaryLoanEntryCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOrdinaryLoanEntryReceiptSupplement.json");
        for(Object raw:Json.array(ordinaryLoanEntryCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOrdinaryLoanEntryReceiptSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeOrdinaryLoanEntryReceiptSupplement.json",DP12_ORDINARY_LOAN_ENTRY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOrdinaryLoanEntryReceiptSupplement.json");
        byte[] registeredCustodyR4=source.apply("DP12_NativeRegisteredStorageCustodySupplement_r4.json");
        requireHash(registeredCustodyR4,DP12_REGISTERED_STORAGE_CUSTODY_R4_SUPPLEMENT_SHA256,"DP12_NativeRegisteredStorageCustodySupplement_r4.json");
        Map<String,Object> registeredCustodyR4Correction=object(Json.parse(registeredCustodyR4));
        require("AIC.DesignEvidenceSupplement/1".equals(registeredCustodyR4Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(registeredCustodyR4Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeRegisteredStorageCustodySupplement_r4.json");
        for(Object raw:Json.array(registeredCustodyR4Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeRegisteredStorageCustodySupplement_r4.json");}
        require(hashes.putIfAbsent("DP12_NativeRegisteredStorageCustodySupplement_r4.json",DP12_REGISTERED_STORAGE_CUSTODY_R4_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeRegisteredStorageCustodySupplement_r4.json");
        byte[] privateViewLease=source.apply("DP12_NativePrivateViewAndLeaseSettlementSupplement.json");
        requireHash(privateViewLease,DP12_PRIVATE_VIEW_LEASE_SUPPLEMENT_SHA256,"DP12_NativePrivateViewAndLeaseSettlementSupplement.json");
        Map<String,Object> privateViewLeaseCorrection=object(Json.parse(privateViewLease));
        require("AIC.DesignEvidenceSupplement/1".equals(privateViewLeaseCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(privateViewLeaseCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativePrivateViewAndLeaseSettlementSupplement.json");
        for(Object raw:Json.array(privateViewLeaseCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativePrivateViewAndLeaseSettlementSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativePrivateViewAndLeaseSettlementSupplement.json",DP12_PRIVATE_VIEW_LEASE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativePrivateViewAndLeaseSettlementSupplement.json");
        byte[] ordinaryEscape=source.apply("DP12_NativeOrdinaryEscapeAndDynamicElementReturnSupplement.json");
        requireHash(ordinaryEscape,DP12_ORDINARY_ESCAPE_SUPPLEMENT_SHA256,"DP12_NativeOrdinaryEscapeAndDynamicElementReturnSupplement.json");
        Map<String,Object> ordinaryEscapeCorrection=object(Json.parse(ordinaryEscape));
        require("AIC.DesignEvidenceSupplement/1".equals(ordinaryEscapeCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(ordinaryEscapeCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOrdinaryEscapeAndDynamicElementReturnSupplement.json");
        for(Object raw:Json.array(ordinaryEscapeCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOrdinaryEscapeAndDynamicElementReturnSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeOrdinaryEscapeAndDynamicElementReturnSupplement.json",DP12_ORDINARY_ESCAPE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOrdinaryEscapeAndDynamicElementReturnSupplement.json");
        byte[] privateCarrier=source.apply("DP12_NativePrivateCarrierTransferSupplement.json");
        requireHash(privateCarrier,DP12_PRIVATE_CARRIER_TRANSFER_SUPPLEMENT_SHA256,"DP12_NativePrivateCarrierTransferSupplement.json");
        Map<String,Object> privateCarrierCorrection=object(Json.parse(privateCarrier));
        require("AIC.DesignEvidenceSupplement/1".equals(privateCarrierCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(privateCarrierCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativePrivateCarrierTransferSupplement.json");
        for(Object raw:Json.array(privateCarrierCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativePrivateCarrierTransferSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativePrivateCarrierTransferSupplement.json",DP12_PRIVATE_CARRIER_TRANSFER_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativePrivateCarrierTransferSupplement.json");
        byte[] immutableLoanEntry=source.apply("DP12_NativeImmutableLoanEntrySupplement.json");
        requireHash(immutableLoanEntry,DP12_IMMUTABLE_LOAN_ENTRY_SUPPLEMENT_SHA256,"DP12_NativeImmutableLoanEntrySupplement.json");
        Map<String,Object> immutableLoanEntryCorrection=object(Json.parse(immutableLoanEntry));
        require("AIC.DesignEvidenceSupplement/1".equals(immutableLoanEntryCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(immutableLoanEntryCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeImmutableLoanEntrySupplement.json");
        for(Object raw:Json.array(immutableLoanEntryCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeImmutableLoanEntrySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeImmutableLoanEntrySupplement.json",DP12_IMMUTABLE_LOAN_ENTRY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeImmutableLoanEntrySupplement.json");
        byte[] privateRaw=source.apply("DP12_NativePrivateRawBoundarySupplement.json");
        requireHash(privateRaw,DP12_PRIVATE_RAW_BOUNDARY_SUPPLEMENT_SHA256,"DP12_NativePrivateRawBoundarySupplement.json");
        Map<String,Object> privateRawCorrection=object(Json.parse(privateRaw));
        require("AIC.DesignEvidenceSupplement/1".equals(privateRawCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(privateRawCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativePrivateRawBoundarySupplement.json");
        for(Object raw:Json.array(privateRawCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativePrivateRawBoundarySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativePrivateRawBoundarySupplement.json",DP12_PRIVATE_RAW_BOUNDARY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativePrivateRawBoundarySupplement.json");
        byte[] forestR5=source.apply("DP12_NativeOwnershipForestAndShareSupplement_r5.json");
        requireHash(forestR5,DP12_OWNER_FOREST_R5_SUPPLEMENT_SHA256,"DP12_NativeOwnershipForestAndShareSupplement_r5.json");
        Map<String,Object> forestR5Correction=object(Json.parse(forestR5));
        require("AIC.DesignEvidenceSupplement/1".equals(forestR5Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(forestR5Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOwnershipForestAndShareSupplement_r5.json");
        for(Object raw:Json.array(forestR5Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOwnershipForestAndShareSupplement_r5.json");}
        require(hashes.putIfAbsent("DP12_NativeOwnershipForestAndShareSupplement_r5.json",DP12_OWNER_FOREST_R5_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOwnershipForestAndShareSupplement_r5.json");
        byte[] aggregateSourceEscape=source.apply("DP12_NativeAggregateSourceAndNestedElementEscapeSupplement.json");
        requireHash(aggregateSourceEscape,DP12_AGGREGATE_SOURCE_ESCAPE_SUPPLEMENT_SHA256,"DP12_NativeAggregateSourceAndNestedElementEscapeSupplement.json");
        Map<String,Object> aggregateSourceEscapeCorrection=object(Json.parse(aggregateSourceEscape));
        require("AIC.DesignEvidenceSupplement/1".equals(aggregateSourceEscapeCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(aggregateSourceEscapeCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeAggregateSourceAndNestedElementEscapeSupplement.json");
        for(Object raw:Json.array(aggregateSourceEscapeCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeAggregateSourceAndNestedElementEscapeSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeAggregateSourceAndNestedElementEscapeSupplement.json",DP12_AGGREGATE_SOURCE_ESCAPE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeAggregateSourceAndNestedElementEscapeSupplement.json");
        byte[] dynamicLoanEntry=source.apply("DP12_NativeDynamicLoanEntryReceiptSupplement.json");
        requireHash(dynamicLoanEntry,DP12_DYNAMIC_LOAN_ENTRY_SUPPLEMENT_SHA256,"DP12_NativeDynamicLoanEntryReceiptSupplement.json");
        Map<String,Object> dynamicLoanEntryCorrection=object(Json.parse(dynamicLoanEntry));
        require("AIC.DesignEvidenceSupplement/1".equals(dynamicLoanEntryCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(dynamicLoanEntryCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeDynamicLoanEntryReceiptSupplement.json");
        for(Object raw:Json.array(dynamicLoanEntryCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeDynamicLoanEntryReceiptSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeDynamicLoanEntryReceiptSupplement.json",DP12_DYNAMIC_LOAN_ENTRY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeDynamicLoanEntryReceiptSupplement.json");
        byte[] forestR6=source.apply("DP12_NativeOwnershipForestAndShareSupplement_r6.json");
        requireHash(forestR6,DP12_OWNER_FOREST_R6_SUPPLEMENT_SHA256,"DP12_NativeOwnershipForestAndShareSupplement_r6.json");
        Map<String,Object> forestR6Correction=object(Json.parse(forestR6));
        require("AIC.DesignEvidenceSupplement/1".equals(forestR6Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(forestR6Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOwnershipForestAndShareSupplement_r6.json");
        for(Object raw:Json.array(forestR6Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOwnershipForestAndShareSupplement_r6.json");}
        require(hashes.putIfAbsent("DP12_NativeOwnershipForestAndShareSupplement_r6.json",DP12_OWNER_FOREST_R6_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOwnershipForestAndShareSupplement_r6.json");
        byte[] capabilityLoan=source.apply("DP12_NativeCapabilityLoanSupplement.json");
        requireHash(capabilityLoan,DP12_CAPABILITY_LOAN_SUPPLEMENT_SHA256,"DP12_NativeCapabilityLoanSupplement.json");
        Map<String,Object> capabilityLoanCorrection=object(Json.parse(capabilityLoan));
        require("AIC.DesignEvidenceSupplement/1".equals(capabilityLoanCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(capabilityLoanCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeCapabilityLoanSupplement.json");
        for(Object raw:Json.array(capabilityLoanCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeCapabilityLoanSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeCapabilityLoanSupplement.json",DP12_CAPABILITY_LOAN_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeCapabilityLoanSupplement.json");
        byte[] capabilityLoanGroup=source.apply("DP12_NativeCapabilityLoanGroupSupplement.json");
        requireHash(capabilityLoanGroup,DP12_CAPABILITY_LOAN_GROUP_SUPPLEMENT_SHA256,"DP12_NativeCapabilityLoanGroupSupplement.json");
        Map<String,Object> capabilityLoanGroupCorrection=object(Json.parse(capabilityLoanGroup));
        require("AIC.DesignEvidenceSupplement/1".equals(capabilityLoanGroupCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(capabilityLoanGroupCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeCapabilityLoanGroupSupplement.json");
        for(Object raw:Json.array(capabilityLoanGroupCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeCapabilityLoanGroupSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeCapabilityLoanGroupSupplement.json",DP12_CAPABILITY_LOAN_GROUP_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeCapabilityLoanGroupSupplement.json");
        byte[] forestR7=source.apply("DP12_NativeOwnershipForestAndShareSupplement_r7.json");
        requireHash(forestR7,DP12_OWNER_FOREST_R7_SUPPLEMENT_SHA256,"DP12_NativeOwnershipForestAndShareSupplement_r7.json");
        Map<String,Object> forestR7Correction=object(Json.parse(forestR7));
        require("AIC.DesignEvidenceSupplement/1".equals(forestR7Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(forestR7Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOwnershipForestAndShareSupplement_r7.json");
        for(Object raw:Json.array(forestR7Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOwnershipForestAndShareSupplement_r7.json");}
        require(hashes.putIfAbsent("DP12_NativeOwnershipForestAndShareSupplement_r7.json",DP12_OWNER_FOREST_R7_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOwnershipForestAndShareSupplement_r7.json");
        byte[] forestR8=source.apply("DP12_NativeOwnershipForestAndShareSupplement_r8.json");
        requireHash(forestR8,DP12_OWNER_FOREST_R8_SUPPLEMENT_SHA256,"DP12_NativeOwnershipForestAndShareSupplement_r8.json");
        Map<String,Object> forestR8Correction=object(Json.parse(forestR8));
        require("AIC.DesignEvidenceSupplement/1".equals(forestR8Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(forestR8Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOwnershipForestAndShareSupplement_r8.json");
        for(Object raw:Json.array(forestR8Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOwnershipForestAndShareSupplement_r8.json");}
        require(hashes.putIfAbsent("DP12_NativeOwnershipForestAndShareSupplement_r8.json",DP12_OWNER_FOREST_R8_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOwnershipForestAndShareSupplement_r8.json");
        byte[] referenceStatic=source.apply("DP12_ReferenceStaticAndOrdinaryMemorySupplement.json");
        requireHash(referenceStatic,DP12_REFERENCE_STATIC_ORDINARY_SUPPLEMENT_SHA256,"DP12_ReferenceStaticAndOrdinaryMemorySupplement.json");
        Map<String,Object> referenceStaticCorrection=object(Json.parse(referenceStatic));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceStaticCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceStaticCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceStaticAndOrdinaryMemorySupplement.json");
        for(Object raw:Json.array(referenceStaticCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceStaticAndOrdinaryMemorySupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceStaticAndOrdinaryMemorySupplement.json",DP12_REFERENCE_STATIC_ORDINARY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceStaticAndOrdinaryMemorySupplement.json");
        byte[] actorCarrier=source.apply("DP12_NativeActorCarrierTransportSupplement.json");
        requireHash(actorCarrier,DP12_ACTOR_CARRIER_SUPPLEMENT_SHA256,"DP12_NativeActorCarrierTransportSupplement.json");
        Map<String,Object> actorCarrierCorrection=object(Json.parse(actorCarrier));
        require("AIC.DesignEvidenceSupplement/1".equals(actorCarrierCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorCarrierCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorCarrierTransportSupplement.json");
        for(Object raw:Json.array(actorCarrierCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorCarrierTransportSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorCarrierTransportSupplement.json",DP12_ACTOR_CARRIER_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorCarrierTransportSupplement.json");
        byte[] ordinaryDescendantReturn=source.apply("DP12_NativeOrdinaryDescendantReturnSupplement.json");
        requireHash(ordinaryDescendantReturn,DP12_ORDINARY_DESCENDANT_RETURN_SUPPLEMENT_SHA256,"DP12_NativeOrdinaryDescendantReturnSupplement.json");
        Map<String,Object> ordinaryDescendantReturnCorrection=object(Json.parse(ordinaryDescendantReturn));
        require("AIC.DesignEvidenceSupplement/1".equals(ordinaryDescendantReturnCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(ordinaryDescendantReturnCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOrdinaryDescendantReturnSupplement.json");
        for(Object raw:Json.array(ordinaryDescendantReturnCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOrdinaryDescendantReturnSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeOrdinaryDescendantReturnSupplement.json",DP12_ORDINARY_DESCENDANT_RETURN_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOrdinaryDescendantReturnSupplement.json");
        byte[] referenceOwnerForest=source.apply("DP12_ReferenceOwnershipForestSupplement.json");
        requireHash(referenceOwnerForest,DP12_REFERENCE_OWNER_FOREST_SUPPLEMENT_SHA256,"DP12_ReferenceOwnershipForestSupplement.json");
        Map<String,Object> referenceOwnerForestCorrection=object(Json.parse(referenceOwnerForest));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceOwnerForestCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceOwnerForestCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceOwnershipForestSupplement.json");
        for(Object raw:Json.array(referenceOwnerForestCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceOwnershipForestSupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceOwnershipForestSupplement.json",DP12_REFERENCE_OWNER_FOREST_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceOwnershipForestSupplement.json");
        byte[] referenceOwnerForestR2=source.apply("DP12_ReferenceOwnershipForestSupplement_r2.json");
        requireHash(referenceOwnerForestR2,DP12_REFERENCE_OWNER_FOREST_R2_SUPPLEMENT_SHA256,"DP12_ReferenceOwnershipForestSupplement_r2.json");
        Map<String,Object> referenceOwnerForestR2Correction=object(Json.parse(referenceOwnerForestR2));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceOwnerForestR2Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceOwnerForestR2Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceOwnershipForestSupplement_r2.json");
        for(Object raw:Json.array(referenceOwnerForestR2Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceOwnershipForestSupplement_r2.json");}
        require(hashes.putIfAbsent("DP12_ReferenceOwnershipForestSupplement_r2.json",DP12_REFERENCE_OWNER_FOREST_R2_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceOwnershipForestSupplement_r2.json");
        byte[] actorCapabilityLoan=source.apply("DP12_NativeActorCapabilityLoanSupplement.json");
        requireHash(actorCapabilityLoan,DP12_ACTOR_CAPABILITY_LOAN_SUPPLEMENT_SHA256,"DP12_NativeActorCapabilityLoanSupplement.json");
        Map<String,Object> actorCapabilityLoanCorrection=object(Json.parse(actorCapabilityLoan));
        require("AIC.DesignEvidenceSupplement/1".equals(actorCapabilityLoanCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorCapabilityLoanCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorCapabilityLoanSupplement.json");
        for(Object raw:Json.array(actorCapabilityLoanCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorCapabilityLoanSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorCapabilityLoanSupplement.json",DP12_ACTOR_CAPABILITY_LOAN_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorCapabilityLoanSupplement.json");
        byte[] actorResultEscrow=source.apply("DP12_NativeActorResultEscrowSupplement.json");
        requireHash(actorResultEscrow,DP12_ACTOR_RESULT_ESCROW_SUPPLEMENT_SHA256,"DP12_NativeActorResultEscrowSupplement.json");
        Map<String,Object> actorResultEscrowCorrection=object(Json.parse(actorResultEscrow));
        require("AIC.DesignEvidenceSupplement/1".equals(actorResultEscrowCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorResultEscrowCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorResultEscrowSupplement.json");
        for(Object raw:Json.array(actorResultEscrowCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorResultEscrowSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorResultEscrowSupplement.json",DP12_ACTOR_RESULT_ESCROW_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorResultEscrowSupplement.json");
        byte[] actorValue=source.apply("DP12_NativeActorValueTransportSupplement.json");
        requireHash(actorValue,DP12_ACTOR_VALUE_SUPPLEMENT_SHA256,"DP12_NativeActorValueTransportSupplement.json");
        Map<String,Object> actorValueCorrection=object(Json.parse(actorValue));
        require("AIC.DesignEvidenceSupplement/1".equals(actorValueCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorValueCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorValueTransportSupplement.json");
        for(Object raw:Json.array(actorValueCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorValueTransportSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorValueTransportSupplement.json",DP12_ACTOR_VALUE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorValueTransportSupplement.json");
        byte[] ordinaryDeclaredSource=source.apply("DP12_NativeOrdinaryDeclaredSourceAndRetainedFrameSupplement.json");
        requireHash(ordinaryDeclaredSource,DP12_ORDINARY_DECLARED_SOURCE_SUPPLEMENT_SHA256,"DP12_NativeOrdinaryDeclaredSourceAndRetainedFrameSupplement.json");
        Map<String,Object> ordinaryDeclaredSourceCorrection=object(Json.parse(ordinaryDeclaredSource));
        require("AIC.DesignEvidenceSupplement/1".equals(ordinaryDeclaredSourceCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(ordinaryDeclaredSourceCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOrdinaryDeclaredSourceAndRetainedFrameSupplement.json");
        for(Object raw:Json.array(ordinaryDeclaredSourceCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOrdinaryDeclaredSourceAndRetainedFrameSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeOrdinaryDeclaredSourceAndRetainedFrameSupplement.json",DP12_ORDINARY_DECLARED_SOURCE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOrdinaryDeclaredSourceAndRetainedFrameSupplement.json");
        byte[] storedCallLoanEscape=source.apply("DP12_NativeStoredCallLoanEscapePolicySupplement.json");
        requireHash(storedCallLoanEscape,DP12_STORED_CALL_LOAN_ESCAPE_SUPPLEMENT_SHA256,"DP12_NativeStoredCallLoanEscapePolicySupplement.json");
        Map<String,Object> storedCallLoanEscapeCorrection=object(Json.parse(storedCallLoanEscape));
        require("AIC.DesignEvidenceSupplement/1".equals(storedCallLoanEscapeCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(storedCallLoanEscapeCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeStoredCallLoanEscapePolicySupplement.json");
        for(Object raw:Json.array(storedCallLoanEscapeCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeStoredCallLoanEscapePolicySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeStoredCallLoanEscapePolicySupplement.json",DP12_STORED_CALL_LOAN_ESCAPE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeStoredCallLoanEscapePolicySupplement.json");
        byte[] actorArgumentBank=source.apply("DP12_NativeActorArgumentBankSupplement.json");
        requireHash(actorArgumentBank,DP12_ACTOR_ARGUMENT_BANK_SUPPLEMENT_SHA256,"DP12_NativeActorArgumentBankSupplement.json");
        Map<String,Object> actorArgumentBankCorrection=object(Json.parse(actorArgumentBank));
        require("AIC.DesignEvidenceSupplement/1".equals(actorArgumentBankCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorArgumentBankCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorArgumentBankSupplement.json");
        for(Object raw:Json.array(actorArgumentBankCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorArgumentBankSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorArgumentBankSupplement.json",DP12_ACTOR_ARGUMENT_BANK_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorArgumentBankSupplement.json");
        byte[] actorResultCarrier=source.apply("DP12_NativeActorResultCarrierAndRetentionSupplement.json");
        requireHash(actorResultCarrier,DP12_ACTOR_RESULT_CARRIER_SUPPLEMENT_SHA256,"DP12_NativeActorResultCarrierAndRetentionSupplement.json");
        Map<String,Object> actorResultCarrierCorrection=object(Json.parse(actorResultCarrier));
        require("AIC.DesignEvidenceSupplement/1".equals(actorResultCarrierCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorResultCarrierCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorResultCarrierAndRetentionSupplement.json");
        for(Object raw:Json.array(actorResultCarrierCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorResultCarrierAndRetentionSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorResultCarrierAndRetentionSupplement.json",DP12_ACTOR_RESULT_CARRIER_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorResultCarrierAndRetentionSupplement.json");
        byte[] immutableLoanEntryR2=source.apply("DP12_NativeImmutableLoanEntrySupplement_r2.json");
        requireHash(immutableLoanEntryR2,DP12_IMMUTABLE_LOAN_ENTRY_R2_SUPPLEMENT_SHA256,"DP12_NativeImmutableLoanEntrySupplement_r2.json");
        Map<String,Object> immutableLoanEntryR2Correction=object(Json.parse(immutableLoanEntryR2));
        require("AIC.DesignEvidenceSupplement/1".equals(immutableLoanEntryR2Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(immutableLoanEntryR2Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeImmutableLoanEntrySupplement_r2.json");
        for(Object raw:Json.array(immutableLoanEntryR2Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeImmutableLoanEntrySupplement_r2.json");}
        require(hashes.putIfAbsent("DP12_NativeImmutableLoanEntrySupplement_r2.json",DP12_IMMUTABLE_LOAN_ENTRY_R2_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeImmutableLoanEntrySupplement_r2.json");
        byte[] actorTerminalRegistry=source.apply("DP12_NativeActorTerminalRegistrySupplement.json");
        requireHash(actorTerminalRegistry,DP12_ACTOR_TERMINAL_REGISTRY_SUPPLEMENT_SHA256,"DP12_NativeActorTerminalRegistrySupplement.json");
        Map<String,Object> actorTerminalRegistryCorrection=object(Json.parse(actorTerminalRegistry));
        require("AIC.DesignEvidenceSupplement/1".equals(actorTerminalRegistryCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorTerminalRegistryCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorTerminalRegistrySupplement.json");
        for(Object raw:Json.array(actorTerminalRegistryCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorTerminalRegistrySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorTerminalRegistrySupplement.json",DP12_ACTOR_TERMINAL_REGISTRY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorTerminalRegistrySupplement.json");
        byte[] ownerForestTopAlias=source.apply("DP12_NativeOwnerForestTopAliasSupplement.json");
        requireHash(ownerForestTopAlias,DP12_OWNER_FOREST_TOP_ALIAS_SUPPLEMENT_SHA256,"DP12_NativeOwnerForestTopAliasSupplement.json");
        Map<String,Object> ownerForestTopAliasCorrection=object(Json.parse(ownerForestTopAlias));
        require("AIC.DesignEvidenceSupplement/1".equals(ownerForestTopAliasCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(ownerForestTopAliasCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeOwnerForestTopAliasSupplement.json");
        for(Object raw:Json.array(ownerForestTopAliasCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeOwnerForestTopAliasSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeOwnerForestTopAliasSupplement.json",DP12_OWNER_FOREST_TOP_ALIAS_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeOwnerForestTopAliasSupplement.json");
        byte[] containedRaw=source.apply("DP12_NativeContainedRawCustodySupplement.json");
        requireHash(containedRaw,DP12_CONTAINED_RAW_SUPPLEMENT_SHA256,"DP12_NativeContainedRawCustodySupplement.json");
        Map<String,Object> containedRawCorrection=object(Json.parse(containedRaw));
        require("AIC.DesignEvidenceSupplement/1".equals(containedRawCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(containedRawCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeContainedRawCustodySupplement.json");
        for(Object raw:Json.array(containedRawCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeContainedRawCustodySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeContainedRawCustodySupplement.json",DP12_CONTAINED_RAW_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeContainedRawCustodySupplement.json");
        byte[] referenceBorrowGroup=source.apply("DP12_ReferenceBorrowGroupSupplement.json");
        requireHash(referenceBorrowGroup,DP12_REFERENCE_BORROW_GROUP_SUPPLEMENT_SHA256,"DP12_ReferenceBorrowGroupSupplement.json");
        Map<String,Object> referenceBorrowGroupCorrection=object(Json.parse(referenceBorrowGroup));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceBorrowGroupCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceBorrowGroupCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceBorrowGroupSupplement.json");
        for(Object raw:Json.array(referenceBorrowGroupCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceBorrowGroupSupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceBorrowGroupSupplement.json",DP12_REFERENCE_BORROW_GROUP_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceBorrowGroupSupplement.json");
        byte[] actorOrdinaryLoan=source.apply("DP12_NativeActorOrdinaryLoanSupplement.json");
        requireHash(actorOrdinaryLoan,DP12_ACTOR_ORDINARY_LOAN_SUPPLEMENT_SHA256,"DP12_NativeActorOrdinaryLoanSupplement.json");
        Map<String,Object> actorOrdinaryLoanCorrection=object(Json.parse(actorOrdinaryLoan));
        require("AIC.DesignEvidenceSupplement/1".equals(actorOrdinaryLoanCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorOrdinaryLoanCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorOrdinaryLoanSupplement.json");
        for(Object raw:Json.array(actorOrdinaryLoanCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorOrdinaryLoanSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorOrdinaryLoanSupplement.json",DP12_ACTOR_ORDINARY_LOAN_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorOrdinaryLoanSupplement.json");
        byte[] dynamicActorRead=source.apply("DP12_NativeDynamicActorReadSupplement.json");
        requireHash(dynamicActorRead,DP12_DYNAMIC_ACTOR_READ_SUPPLEMENT_SHA256,"DP12_NativeDynamicActorReadSupplement.json");
        Map<String,Object> dynamicActorReadCorrection=object(Json.parse(dynamicActorRead));
        require("AIC.DesignEvidenceSupplement/1".equals(dynamicActorReadCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(dynamicActorReadCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeDynamicActorReadSupplement.json");
        for(Object raw:Json.array(dynamicActorReadCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeDynamicActorReadSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeDynamicActorReadSupplement.json",DP12_DYNAMIC_ACTOR_READ_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeDynamicActorReadSupplement.json");
        byte[] dynamicActorWrite=source.apply("DP12_NativeDynamicActorWriteSupplement.json");
        requireHash(dynamicActorWrite,DP12_DYNAMIC_ACTOR_WRITE_SUPPLEMENT_SHA256,"DP12_NativeDynamicActorWriteSupplement.json");
        Map<String,Object> dynamicActorWriteCorrection=object(Json.parse(dynamicActorWrite));
        require("AIC.DesignEvidenceSupplement/1".equals(dynamicActorWriteCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(dynamicActorWriteCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeDynamicActorWriteSupplement.json");
        for(Object raw:Json.array(dynamicActorWriteCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeDynamicActorWriteSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeDynamicActorWriteSupplement.json",DP12_DYNAMIC_ACTOR_WRITE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeDynamicActorWriteSupplement.json");
        byte[] detachedResultSettlement=source.apply("DP12_NativeDetachedResultSettlementSupplement.json");
        requireHash(detachedResultSettlement,DP12_DETACHED_RESULT_SETTLEMENT_SUPPLEMENT_SHA256,"DP12_NativeDetachedResultSettlementSupplement.json");
        Map<String,Object> detachedResultSettlementCorrection=object(Json.parse(detachedResultSettlement));
        require("AIC.DesignEvidenceSupplement/1".equals(detachedResultSettlementCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(detachedResultSettlementCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeDetachedResultSettlementSupplement.json");
        for(Object raw:Json.array(detachedResultSettlementCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeDetachedResultSettlementSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeDetachedResultSettlementSupplement.json",DP12_DETACHED_RESULT_SETTLEMENT_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeDetachedResultSettlementSupplement.json");
        byte[] referenceActorResult=source.apply("DP12_ReferenceActorResultEscrowSupplement.json");
        requireHash(referenceActorResult,DP12_REFERENCE_ACTOR_RESULT_SUPPLEMENT_SHA256,"DP12_ReferenceActorResultEscrowSupplement.json");
        Map<String,Object> referenceActorResultCorrection=object(Json.parse(referenceActorResult));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceActorResultCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceActorResultCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceActorResultEscrowSupplement.json");
        for(Object raw:Json.array(referenceActorResultCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceActorResultEscrowSupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceActorResultEscrowSupplement.json",DP12_REFERENCE_ACTOR_RESULT_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceActorResultEscrowSupplement.json");
        byte[] registeredBorrowGroup=source.apply("DP12_NativeRegisteredBorrowGroupSupplement.json");
        requireHash(registeredBorrowGroup,DP12_REGISTERED_BORROW_GROUP_SUPPLEMENT_SHA256,"DP12_NativeRegisteredBorrowGroupSupplement.json");
        Map<String,Object> registeredBorrowGroupCorrection=object(Json.parse(registeredBorrowGroup));
        require("AIC.DesignEvidenceSupplement/1".equals(registeredBorrowGroupCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(registeredBorrowGroupCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeRegisteredBorrowGroupSupplement.json");
        for(Object raw:Json.array(registeredBorrowGroupCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeRegisteredBorrowGroupSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeRegisteredBorrowGroupSupplement.json",DP12_REGISTERED_BORROW_GROUP_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeRegisteredBorrowGroupSupplement.json");
        byte[] dynamicCapturedActorEscape=source.apply("DP12_NativeDynamicCapturedActorEscapeSupplement.json");
        requireHash(dynamicCapturedActorEscape,DP12_DYNAMIC_CAPTURED_ACTOR_ESCAPE_SUPPLEMENT_SHA256,"DP12_NativeDynamicCapturedActorEscapeSupplement.json");
        Map<String,Object> dynamicCapturedActorEscapeCorrection=object(Json.parse(dynamicCapturedActorEscape));
        require("AIC.DesignEvidenceSupplement/1".equals(dynamicCapturedActorEscapeCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(dynamicCapturedActorEscapeCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeDynamicCapturedActorEscapeSupplement.json");
        for(Object raw:Json.array(dynamicCapturedActorEscapeCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeDynamicCapturedActorEscapeSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeDynamicCapturedActorEscapeSupplement.json",DP12_DYNAMIC_CAPTURED_ACTOR_ESCAPE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeDynamicCapturedActorEscapeSupplement.json");
        byte[] actorTerminalProjection=source.apply("DP12_NativeActorTerminalProjectionSupplement.json");
        requireHash(actorTerminalProjection,DP12_ACTOR_TERMINAL_PROJECTION_SUPPLEMENT_SHA256,"DP12_NativeActorTerminalProjectionSupplement.json");
        Map<String,Object> actorTerminalProjectionCorrection=object(Json.parse(actorTerminalProjection));
        require("AIC.DesignEvidenceSupplement/1".equals(actorTerminalProjectionCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorTerminalProjectionCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorTerminalProjectionSupplement.json");
        for(Object raw:Json.array(actorTerminalProjectionCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorTerminalProjectionSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorTerminalProjectionSupplement.json",DP12_ACTOR_TERMINAL_PROJECTION_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorTerminalProjectionSupplement.json");
        byte[] actorTerminalLayoutRegistry=source.apply("DP12_NativeActorTerminalLayoutRegistrySupplement.json");
        requireHash(actorTerminalLayoutRegistry,DP12_ACTOR_TERMINAL_LAYOUT_REGISTRY_SUPPLEMENT_SHA256,"DP12_NativeActorTerminalLayoutRegistrySupplement.json");
        Map<String,Object> actorTerminalLayoutRegistryCorrection=object(Json.parse(actorTerminalLayoutRegistry));
        require("AIC.DesignEvidenceSupplement/1".equals(actorTerminalLayoutRegistryCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorTerminalLayoutRegistryCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorTerminalLayoutRegistrySupplement.json");
        for(Object raw:Json.array(actorTerminalLayoutRegistryCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorTerminalLayoutRegistrySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorTerminalLayoutRegistrySupplement.json",DP12_ACTOR_TERMINAL_LAYOUT_REGISTRY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorTerminalLayoutRegistrySupplement.json");
        byte[] nestedBorrowGroup=source.apply("DP12_NativeNestedBorrowGroupSupplement.json");
        requireHash(nestedBorrowGroup,DP12_NESTED_BORROW_GROUP_SUPPLEMENT_SHA256,"DP12_NativeNestedBorrowGroupSupplement.json");
        Map<String,Object> nestedBorrowGroupCorrection=object(Json.parse(nestedBorrowGroup));
        require("AIC.DesignEvidenceSupplement/1".equals(nestedBorrowGroupCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(nestedBorrowGroupCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeNestedBorrowGroupSupplement.json");
        for(Object raw:Json.array(nestedBorrowGroupCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeNestedBorrowGroupSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeNestedBorrowGroupSupplement.json",DP12_NESTED_BORROW_GROUP_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeNestedBorrowGroupSupplement.json");
        byte[] referenceActorHandleProjection=source.apply("DP12_ReferenceActorHandleAndProjectionSupplement.json");
        requireHash(referenceActorHandleProjection,DP12_REFERENCE_ACTOR_HANDLE_PROJECTION_SUPPLEMENT_SHA256,"DP12_ReferenceActorHandleAndProjectionSupplement.json");
        Map<String,Object> referenceActorHandleProjectionCorrection=object(Json.parse(referenceActorHandleProjection));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceActorHandleProjectionCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceActorHandleProjectionCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceActorHandleAndProjectionSupplement.json");
        for(Object raw:Json.array(referenceActorHandleProjectionCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceActorHandleAndProjectionSupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceActorHandleAndProjectionSupplement.json",DP12_REFERENCE_ACTOR_HANDLE_PROJECTION_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceActorHandleAndProjectionSupplement.json");
        byte[] referenceActorFailureDiagnostic=source.apply("DP12_ReferenceActorFailureDiagnosticSupplement.json");
        requireHash(referenceActorFailureDiagnostic,DP12_REFERENCE_ACTOR_FAILURE_DIAGNOSTIC_SUPPLEMENT_SHA256,"DP12_ReferenceActorFailureDiagnosticSupplement.json");
        Map<String,Object> referenceActorFailureDiagnosticCorrection=object(Json.parse(referenceActorFailureDiagnostic));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceActorFailureDiagnosticCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceActorFailureDiagnosticCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceActorFailureDiagnosticSupplement.json");
        for(Object raw:Json.array(referenceActorFailureDiagnosticCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceActorFailureDiagnosticSupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceActorFailureDiagnosticSupplement.json",DP12_REFERENCE_ACTOR_FAILURE_DIAGNOSTIC_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceActorFailureDiagnosticSupplement.json");
        byte[] referencePrivateBoundaryCustody=source.apply("DP12_ReferencePrivateBoundaryCustodySupplement.json");
        requireHash(referencePrivateBoundaryCustody,DP12_REFERENCE_PRIVATE_BOUNDARY_CUSTODY_SUPPLEMENT_SHA256,"DP12_ReferencePrivateBoundaryCustodySupplement.json");
        Map<String,Object> referencePrivateBoundaryCustodyCorrection=object(Json.parse(referencePrivateBoundaryCustody));
        require("AIC.DesignEvidenceSupplement/1".equals(referencePrivateBoundaryCustodyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referencePrivateBoundaryCustodyCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferencePrivateBoundaryCustodySupplement.json");
        for(Object raw:Json.array(referencePrivateBoundaryCustodyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferencePrivateBoundaryCustodySupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferencePrivateBoundaryCustodySupplement.json",DP12_REFERENCE_PRIVATE_BOUNDARY_CUSTODY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferencePrivateBoundaryCustodySupplement.json");
        byte[] fixedBorrowGroup=source.apply("DP12_NativeFixedBorrowGroupSupplement.json");
        requireHash(fixedBorrowGroup,DP12_FIXED_BORROW_GROUP_SUPPLEMENT_SHA256,"DP12_NativeFixedBorrowGroupSupplement.json");
        Map<String,Object> fixedBorrowGroupCorrection=object(Json.parse(fixedBorrowGroup));
        require("AIC.DesignEvidenceSupplement/1".equals(fixedBorrowGroupCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(fixedBorrowGroupCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeFixedBorrowGroupSupplement.json");
        for(Object raw:Json.array(fixedBorrowGroupCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeFixedBorrowGroupSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeFixedBorrowGroupSupplement.json",DP12_FIXED_BORROW_GROUP_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeFixedBorrowGroupSupplement.json");
        byte[] dynamicOrdinaryElementCustody=source.apply("DP12_NativeDynamicOrdinaryElementCustodySupplement.json");
        requireHash(dynamicOrdinaryElementCustody,DP12_DYNAMIC_ORDINARY_ELEMENT_CUSTODY_SUPPLEMENT_SHA256,"DP12_NativeDynamicOrdinaryElementCustodySupplement.json");
        Map<String,Object> dynamicOrdinaryElementCustodyCorrection=object(Json.parse(dynamicOrdinaryElementCustody));
        require("AIC.DesignEvidenceSupplement/1".equals(dynamicOrdinaryElementCustodyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(dynamicOrdinaryElementCustodyCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeDynamicOrdinaryElementCustodySupplement.json");
        for(Object raw:Json.array(dynamicOrdinaryElementCustodyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeDynamicOrdinaryElementCustodySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeDynamicOrdinaryElementCustodySupplement.json",DP12_DYNAMIC_ORDINARY_ELEMENT_CUSTODY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeDynamicOrdinaryElementCustodySupplement.json");
        byte[] aggregateSourceEscapeR2=source.apply("DP12_NativeAggregateSourceAndNestedElementEscapeSupplement_r2.json");
        requireHash(aggregateSourceEscapeR2,DP12_AGGREGATE_SOURCE_ESCAPE_R2_SUPPLEMENT_SHA256,"DP12_NativeAggregateSourceAndNestedElementEscapeSupplement_r2.json");
        Map<String,Object> aggregateSourceEscapeR2Correction=object(Json.parse(aggregateSourceEscapeR2));
        require("AIC.DesignEvidenceSupplement/1".equals(aggregateSourceEscapeR2Correction.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(aggregateSourceEscapeR2Correction.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeAggregateSourceAndNestedElementEscapeSupplement_r2.json");
        for(Object raw:Json.array(aggregateSourceEscapeR2Correction.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeAggregateSourceAndNestedElementEscapeSupplement_r2.json");}
        require(hashes.putIfAbsent("DP12_NativeAggregateSourceAndNestedElementEscapeSupplement_r2.json",DP12_AGGREGATE_SOURCE_ESCAPE_R2_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeAggregateSourceAndNestedElementEscapeSupplement_r2.json");
        byte[] nativeActorFailureDiagnostic=source.apply("DP12_NativeActorFailureDiagnosticSupplement.json");
        requireHash(nativeActorFailureDiagnostic,DP12_NATIVE_ACTOR_FAILURE_DIAGNOSTIC_SUPPLEMENT_SHA256,"DP12_NativeActorFailureDiagnosticSupplement.json");
        Map<String,Object> nativeActorFailureDiagnosticCorrection=object(Json.parse(nativeActorFailureDiagnostic));
        require("AIC.DesignEvidenceSupplement/1".equals(nativeActorFailureDiagnosticCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(nativeActorFailureDiagnosticCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorFailureDiagnosticSupplement.json");
        for(Object raw:Json.array(nativeActorFailureDiagnosticCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorFailureDiagnosticSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorFailureDiagnosticSupplement.json",DP12_NATIVE_ACTOR_FAILURE_DIAGNOSTIC_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorFailureDiagnosticSupplement.json");
        byte[] referenceFrameActorPreparation=source.apply("DP12_ReferenceFrameAndActorPreparationSettlementSupplement.json");
        requireHash(referenceFrameActorPreparation,DP12_REFERENCE_FRAME_ACTOR_PREPARATION_SUPPLEMENT_SHA256,"DP12_ReferenceFrameAndActorPreparationSettlementSupplement.json");
        Map<String,Object> referenceFrameActorPreparationCorrection=object(Json.parse(referenceFrameActorPreparation));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceFrameActorPreparationCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceFrameActorPreparationCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceFrameAndActorPreparationSettlementSupplement.json");
        for(Object raw:Json.array(referenceFrameActorPreparationCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceFrameAndActorPreparationSettlementSupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceFrameAndActorPreparationSettlementSupplement.json",DP12_REFERENCE_FRAME_ACTOR_PREPARATION_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceFrameAndActorPreparationSettlementSupplement.json");
        byte[] nativeBorrowedDynamicSpecialRead=source.apply("DP12_NativeBorrowedDynamicSpecialReadSupplement.json");
        requireHash(nativeBorrowedDynamicSpecialRead,DP12_NATIVE_BORROWED_DYNAMIC_SPECIAL_READ_SUPPLEMENT_SHA256,"DP12_NativeBorrowedDynamicSpecialReadSupplement.json");
        Map<String,Object> nativeBorrowedDynamicSpecialReadCorrection=object(Json.parse(nativeBorrowedDynamicSpecialRead));
        require("AIC.DesignEvidenceSupplement/1".equals(nativeBorrowedDynamicSpecialReadCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(nativeBorrowedDynamicSpecialReadCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeBorrowedDynamicSpecialReadSupplement.json");
        for(Object raw:Json.array(nativeBorrowedDynamicSpecialReadCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeBorrowedDynamicSpecialReadSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeBorrowedDynamicSpecialReadSupplement.json",DP12_NATIVE_BORROWED_DYNAMIC_SPECIAL_READ_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeBorrowedDynamicSpecialReadSupplement.json");
        byte[] nativeActorResultBorrowGroup=source.apply("DP12_NativeActorResultBorrowGroupSupplement.json");
        requireHash(nativeActorResultBorrowGroup,DP12_NATIVE_ACTOR_RESULT_BORROW_GROUP_SUPPLEMENT_SHA256,"DP12_NativeActorResultBorrowGroupSupplement.json");
        Map<String,Object> nativeActorResultBorrowGroupCorrection=object(Json.parse(nativeActorResultBorrowGroup));
        require("AIC.DesignEvidenceSupplement/1".equals(nativeActorResultBorrowGroupCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(nativeActorResultBorrowGroupCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorResultBorrowGroupSupplement.json");
        for(Object raw:Json.array(nativeActorResultBorrowGroupCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorResultBorrowGroupSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorResultBorrowGroupSupplement.json",DP12_NATIVE_ACTOR_RESULT_BORROW_GROUP_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorResultBorrowGroupSupplement.json");
        byte[] nativeActorMixedBorrowGroup=source.apply("DP12_NativeActorMixedBorrowGroupSupplement.json");
        requireHash(nativeActorMixedBorrowGroup,DP12_NATIVE_ACTOR_MIXED_BORROW_GROUP_SUPPLEMENT_SHA256,"DP12_NativeActorMixedBorrowGroupSupplement.json");
        Map<String,Object> nativeActorMixedBorrowGroupCorrection=object(Json.parse(nativeActorMixedBorrowGroup));
        require("AIC.DesignEvidenceSupplement/1".equals(nativeActorMixedBorrowGroupCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(nativeActorMixedBorrowGroupCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorMixedBorrowGroupSupplement.json");
        for(Object raw:Json.array(nativeActorMixedBorrowGroupCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorMixedBorrowGroupSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorMixedBorrowGroupSupplement.json",DP12_NATIVE_ACTOR_MIXED_BORROW_GROUP_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorMixedBorrowGroupSupplement.json");
        byte[] referenceSupervisorActorHandleCustody=source.apply("DP12_ReferenceSupervisorActorHandleCustodySupplement.json");
        requireHash(referenceSupervisorActorHandleCustody,DP12_REFERENCE_SUPERVISOR_ACTOR_HANDLE_CUSTODY_SUPPLEMENT_SHA256,"DP12_ReferenceSupervisorActorHandleCustodySupplement.json");
        Map<String,Object> referenceSupervisorActorHandleCustodyCorrection=object(Json.parse(referenceSupervisorActorHandleCustody));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceSupervisorActorHandleCustodyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceSupervisorActorHandleCustodyCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceSupervisorActorHandleCustodySupplement.json");
        for(Object raw:Json.array(referenceSupervisorActorHandleCustodyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceSupervisorActorHandleCustodySupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceSupervisorActorHandleCustodySupplement.json",DP12_REFERENCE_SUPERVISOR_ACTOR_HANDLE_CUSTODY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceSupervisorActorHandleCustodySupplement.json");
        byte[] nestedReadReturnBorrow=source.apply("DP12_NativeNestedReadReturnBorrowSupplement.json");
        requireHash(nestedReadReturnBorrow,DP12_NESTED_READ_RETURN_BORROW_SUPPLEMENT_SHA256,"DP12_NativeNestedReadReturnBorrowSupplement.json");
        Map<String,Object> nestedReadReturnBorrowCorrection=object(Json.parse(nestedReadReturnBorrow));
        require("AIC.DesignEvidenceSupplement/1".equals(nestedReadReturnBorrowCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(nestedReadReturnBorrowCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeNestedReadReturnBorrowSupplement.json");
        for(Object raw:Json.array(nestedReadReturnBorrowCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeNestedReadReturnBorrowSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeNestedReadReturnBorrowSupplement.json",DP12_NESTED_READ_RETURN_BORROW_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeNestedReadReturnBorrowSupplement.json");
        byte[] combinedTerminalGroupKernel=source.apply("DP12_NativeCombinedTerminalGroupKernelSupplement.json");
        requireHash(combinedTerminalGroupKernel,DP12_COMBINED_TERMINAL_GROUP_KERNEL_SUPPLEMENT_SHA256,"DP12_NativeCombinedTerminalGroupKernelSupplement.json");
        Map<String,Object> combinedTerminalGroupKernelCorrection=object(Json.parse(combinedTerminalGroupKernel));
        require("AIC.DesignEvidenceSupplement/1".equals(combinedTerminalGroupKernelCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(combinedTerminalGroupKernelCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeCombinedTerminalGroupKernelSupplement.json");
        for(Object raw:Json.array(combinedTerminalGroupKernelCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeCombinedTerminalGroupKernelSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeCombinedTerminalGroupKernelSupplement.json",DP12_COMBINED_TERMINAL_GROUP_KERNEL_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeCombinedTerminalGroupKernelSupplement.json");
        byte[] combinedTerminalBorrowGroup=source.apply("DP12_NativeCombinedTerminalBorrowGroupSupplement.json");
        requireHash(combinedTerminalBorrowGroup,DP12_COMBINED_TERMINAL_BORROW_GROUP_SUPPLEMENT_SHA256,"DP12_NativeCombinedTerminalBorrowGroupSupplement.json");
        Map<String,Object> combinedTerminalBorrowGroupCorrection=object(Json.parse(combinedTerminalBorrowGroup));
        require("AIC.DesignEvidenceSupplement/1".equals(combinedTerminalBorrowGroupCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(combinedTerminalBorrowGroupCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeCombinedTerminalBorrowGroupSupplement.json");
        for(Object raw:Json.array(combinedTerminalBorrowGroupCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeCombinedTerminalBorrowGroupSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeCombinedTerminalBorrowGroupSupplement.json",DP12_COMBINED_TERMINAL_BORROW_GROUP_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeCombinedTerminalBorrowGroupSupplement.json");
        byte[] referenceSupervisorCapabilityCustody=source.apply("DP12_ReferenceSupervisorCapabilityCustodySupplement.json");
        requireHash(referenceSupervisorCapabilityCustody,DP12_REFERENCE_SUPERVISOR_CAPABILITY_CUSTODY_SUPPLEMENT_SHA256,"DP12_ReferenceSupervisorCapabilityCustodySupplement.json");
        Map<String,Object> referenceSupervisorCapabilityCustodyCorrection=object(Json.parse(referenceSupervisorCapabilityCustody));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceSupervisorCapabilityCustodyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceSupervisorCapabilityCustodyCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceSupervisorCapabilityCustodySupplement.json");
        for(Object raw:Json.array(referenceSupervisorCapabilityCustodyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceSupervisorCapabilityCustodySupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceSupervisorCapabilityCustodySupplement.json",DP12_REFERENCE_SUPERVISOR_CAPABILITY_CUSTODY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceSupervisorCapabilityCustodySupplement.json");
        byte[] referenceBoundaryCapacity=source.apply("DP12_ReferenceBoundaryCapacitySupplement.json");
        requireHash(referenceBoundaryCapacity,DP12_REFERENCE_BOUNDARY_CAPACITY_SUPPLEMENT_SHA256,"DP12_ReferenceBoundaryCapacitySupplement.json");
        Map<String,Object> referenceBoundaryCapacityCorrection=object(Json.parse(referenceBoundaryCapacity));
        require("AIC.DesignEvidenceSupplement/1".equals(referenceBoundaryCapacityCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(referenceBoundaryCapacityCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_ReferenceBoundaryCapacitySupplement.json");
        for(Object raw:Json.array(referenceBoundaryCapacityCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_ReferenceBoundaryCapacitySupplement.json");}
        require(hashes.putIfAbsent("DP12_ReferenceBoundaryCapacitySupplement.json",DP12_REFERENCE_BOUNDARY_CAPACITY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_ReferenceBoundaryCapacitySupplement.json");
        byte[] borrowedElementTypedStore=source.apply("DP12_NativeBorrowedElementTypedStoreSupplement.json");
        requireHash(borrowedElementTypedStore,DP12_BORROWED_ELEMENT_TYPED_STORE_SUPPLEMENT_SHA256,"DP12_NativeBorrowedElementTypedStoreSupplement.json");
        Map<String,Object> borrowedElementTypedStoreCorrection=object(Json.parse(borrowedElementTypedStore));
        require("AIC.DesignEvidenceSupplement/1".equals(borrowedElementTypedStoreCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(borrowedElementTypedStoreCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeBorrowedElementTypedStoreSupplement.json");
        for(Object raw:Json.array(borrowedElementTypedStoreCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeBorrowedElementTypedStoreSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeBorrowedElementTypedStoreSupplement.json",DP12_BORROWED_ELEMENT_TYPED_STORE_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeBorrowedElementTypedStoreSupplement.json");
        byte[] projectedDynamicElementCopyRead=source.apply("DP12_NativeProjectedDynamicElementCopyReadSupplement.json");
        requireHash(projectedDynamicElementCopyRead,DP12_PROJECTED_DYNAMIC_ELEMENT_COPY_READ_SUPPLEMENT_SHA256,"DP12_NativeProjectedDynamicElementCopyReadSupplement.json");
        Map<String,Object> projectedDynamicElementCopyReadCorrection=object(Json.parse(projectedDynamicElementCopyRead));
        require("AIC.DesignEvidenceSupplement/1".equals(projectedDynamicElementCopyReadCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(projectedDynamicElementCopyReadCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeProjectedDynamicElementCopyReadSupplement.json");
        for(Object raw:Json.array(projectedDynamicElementCopyReadCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeProjectedDynamicElementCopyReadSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeProjectedDynamicElementCopyReadSupplement.json",DP12_PROJECTED_DYNAMIC_ELEMENT_COPY_READ_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeProjectedDynamicElementCopyReadSupplement.json");
        byte[] privateRegisteredMixedBorrow=source.apply("DP12_NativePrivateRegisteredMixedBorrowSupplement.json");
        requireHash(privateRegisteredMixedBorrow,DP12_PRIVATE_REGISTERED_MIXED_BORROW_SUPPLEMENT_SHA256,"DP12_NativePrivateRegisteredMixedBorrowSupplement.json");
        Map<String,Object> privateRegisteredMixedBorrowCorrection=object(Json.parse(privateRegisteredMixedBorrow));
        require("AIC.DesignEvidenceSupplement/1".equals(privateRegisteredMixedBorrowCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(privateRegisteredMixedBorrowCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativePrivateRegisteredMixedBorrowSupplement.json");
        for(Object raw:Json.array(privateRegisteredMixedBorrowCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativePrivateRegisteredMixedBorrowSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativePrivateRegisteredMixedBorrowSupplement.json",DP12_PRIVATE_REGISTERED_MIXED_BORROW_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativePrivateRegisteredMixedBorrowSupplement.json");
        byte[] terminalMetadataPrefix=source.apply("DP12_NativeTerminalMetadataPrefixSupplement.json");
        requireHash(terminalMetadataPrefix,DP12_TERMINAL_METADATA_PREFIX_SUPPLEMENT_SHA256,"DP12_NativeTerminalMetadataPrefixSupplement.json");
        Map<String,Object> terminalMetadataPrefixCorrection=object(Json.parse(terminalMetadataPrefix));
        require("AIC.DesignEvidenceSupplement/1".equals(terminalMetadataPrefixCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(terminalMetadataPrefixCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeTerminalMetadataPrefixSupplement.json");
        for(Object raw:Json.array(terminalMetadataPrefixCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeTerminalMetadataPrefixSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeTerminalMetadataPrefixSupplement.json",DP12_TERMINAL_METADATA_PREFIX_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeTerminalMetadataPrefixSupplement.json");
        byte[] sharedControlMetadataResidency=source.apply("DP12_NativeSharedControlMetadataResidencySupplement.json");
        requireHash(sharedControlMetadataResidency,DP12_SHARED_CONTROL_METADATA_RESIDENCY_SUPPLEMENT_SHA256,"DP12_NativeSharedControlMetadataResidencySupplement.json");
        Map<String,Object> sharedControlMetadataResidencyCorrection=object(Json.parse(sharedControlMetadataResidency));
        require("AIC.DesignEvidenceSupplement/1".equals(sharedControlMetadataResidencyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(sharedControlMetadataResidencyCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeSharedControlMetadataResidencySupplement.json");
        for(Object raw:Json.array(sharedControlMetadataResidencyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeSharedControlMetadataResidencySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeSharedControlMetadataResidencySupplement.json",DP12_SHARED_CONTROL_METADATA_RESIDENCY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeSharedControlMetadataResidencySupplement.json");
        byte[] capturedOrdinaryBorrowStorageCopy=source.apply("DP12_NativeCapturedOrdinaryBorrowStorageCopySupplement.json");
        requireHash(capturedOrdinaryBorrowStorageCopy,DP12_CAPTURED_ORDINARY_BORROW_STORAGE_COPY_SUPPLEMENT_SHA256,"DP12_NativeCapturedOrdinaryBorrowStorageCopySupplement.json");
        Map<String,Object> capturedOrdinaryBorrowStorageCopyCorrection=object(Json.parse(capturedOrdinaryBorrowStorageCopy));
        require("AIC.DesignEvidenceSupplement/1".equals(capturedOrdinaryBorrowStorageCopyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(capturedOrdinaryBorrowStorageCopyCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeCapturedOrdinaryBorrowStorageCopySupplement.json");
        for(Object raw:Json.array(capturedOrdinaryBorrowStorageCopyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeCapturedOrdinaryBorrowStorageCopySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeCapturedOrdinaryBorrowStorageCopySupplement.json",DP12_CAPTURED_ORDINARY_BORROW_STORAGE_COPY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeCapturedOrdinaryBorrowStorageCopySupplement.json");
        byte[] allocationLeaseIndexResidency=source.apply("DP12_NativeAllocationLeaseIndexResidencySupplement.json");
        requireHash(allocationLeaseIndexResidency,DP12_ALLOCATION_LEASE_INDEX_RESIDENCY_SUPPLEMENT_SHA256,"DP12_NativeAllocationLeaseIndexResidencySupplement.json");
        Map<String,Object> allocationLeaseIndexResidencyCorrection=object(Json.parse(allocationLeaseIndexResidency));
        require("AIC.DesignEvidenceSupplement/1".equals(allocationLeaseIndexResidencyCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(allocationLeaseIndexResidencyCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeAllocationLeaseIndexResidencySupplement.json");
        for(Object raw:Json.array(allocationLeaseIndexResidencyCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeAllocationLeaseIndexResidencySupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeAllocationLeaseIndexResidencySupplement.json",DP12_ALLOCATION_LEASE_INDEX_RESIDENCY_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeAllocationLeaseIndexResidencySupplement.json");
        byte[] borrowedRegisteredProjectionGuard=source.apply("DP12_NativeBorrowedRegisteredProjectionGuardSupplement.json");
        requireHash(borrowedRegisteredProjectionGuard,DP12_BORROWED_REGISTERED_PROJECTION_GUARD_SUPPLEMENT_SHA256,"DP12_NativeBorrowedRegisteredProjectionGuardSupplement.json");
        Map<String,Object> borrowedRegisteredProjectionGuardCorrection=object(Json.parse(borrowedRegisteredProjectionGuard));
        require("AIC.DesignEvidenceSupplement/1".equals(borrowedRegisteredProjectionGuardCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(borrowedRegisteredProjectionGuardCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeBorrowedRegisteredProjectionGuardSupplement.json");
        for(Object raw:Json.array(borrowedRegisteredProjectionGuardCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeBorrowedRegisteredProjectionGuardSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeBorrowedRegisteredProjectionGuardSupplement.json",DP12_BORROWED_REGISTERED_PROJECTION_GUARD_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeBorrowedRegisteredProjectionGuardSupplement.json");
        byte[] actorStartMetadataPrefix=source.apply("DP12_NativeActorStartMetadataPrefixSupplement.json");
        requireHash(actorStartMetadataPrefix,DP12_ACTOR_START_METADATA_PREFIX_SUPPLEMENT_SHA256,"DP12_NativeActorStartMetadataPrefixSupplement.json");
        Map<String,Object> actorStartMetadataPrefixCorrection=object(Json.parse(actorStartMetadataPrefix));
        require("AIC.DesignEvidenceSupplement/1".equals(actorStartMetadataPrefixCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(actorStartMetadataPrefixCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeActorStartMetadataPrefixSupplement.json");
        for(Object raw:Json.array(actorStartMetadataPrefixCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeActorStartMetadataPrefixSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeActorStartMetadataPrefixSupplement.json",DP12_ACTOR_START_METADATA_PREFIX_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeActorStartMetadataPrefixSupplement.json");
        byte[] scopedPrivateRegisteredMetadataPrefix=source.apply("DP12_NativeScopedPrivateRegisteredMetadataPrefixSupplement.json");
        requireHash(scopedPrivateRegisteredMetadataPrefix,DP12_SCOPED_PRIVATE_REGISTERED_METADATA_PREFIX_SUPPLEMENT_SHA256,"DP12_NativeScopedPrivateRegisteredMetadataPrefixSupplement.json");
        Map<String,Object> scopedPrivateRegisteredMetadataPrefixCorrection=object(Json.parse(scopedPrivateRegisteredMetadataPrefix));
        require("AIC.DesignEvidenceSupplement/1".equals(scopedPrivateRegisteredMetadataPrefixCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(scopedPrivateRegisteredMetadataPrefixCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeScopedPrivateRegisteredMetadataPrefixSupplement.json");
        for(Object raw:Json.array(scopedPrivateRegisteredMetadataPrefixCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeScopedPrivateRegisteredMetadataPrefixSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeScopedPrivateRegisteredMetadataPrefixSupplement.json",DP12_SCOPED_PRIVATE_REGISTERED_METADATA_PREFIX_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeScopedPrivateRegisteredMetadataPrefixSupplement.json");
        byte[] privateCommonSharedFrame=source.apply("DP12_NativePrivateCommonSharedFrameSupplement.json");
        requireHash(privateCommonSharedFrame,DP12_PRIVATE_COMMON_SHARED_FRAME_SUPPLEMENT_SHA256,"DP12_NativePrivateCommonSharedFrameSupplement.json");
        Map<String,Object> privateCommonSharedFrameCorrection=object(Json.parse(privateCommonSharedFrame));
        require("AIC.DesignEvidenceSupplement/1".equals(privateCommonSharedFrameCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(privateCommonSharedFrameCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativePrivateCommonSharedFrameSupplement.json");
        for(Object raw:Json.array(privateCommonSharedFrameCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativePrivateCommonSharedFrameSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativePrivateCommonSharedFrameSupplement.json",DP12_PRIVATE_COMMON_SHARED_FRAME_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativePrivateCommonSharedFrameSupplement.json");
        byte[] dynamicCallHeldPrefix=source.apply("DP12_NativeDynamicCallHeldPrefixSupplement.json");
        requireHash(dynamicCallHeldPrefix,DP12_DYNAMIC_CALL_HELD_PREFIX_SUPPLEMENT_SHA256,"DP12_NativeDynamicCallHeldPrefixSupplement.json");
        Map<String,Object> dynamicCallHeldPrefixCorrection=object(Json.parse(dynamicCallHeldPrefix));
        require("AIC.DesignEvidenceSupplement/1".equals(dynamicCallHeldPrefixCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(dynamicCallHeldPrefixCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeDynamicCallHeldPrefixSupplement.json");
        for(Object raw:Json.array(dynamicCallHeldPrefixCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeDynamicCallHeldPrefixSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeDynamicCallHeldPrefixSupplement.json",DP12_DYNAMIC_CALL_HELD_PREFIX_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeDynamicCallHeldPrefixSupplement.json");
        byte[] completePrivateArgumentResult=source.apply("DP12_NativeCompletePrivateArgumentResultSupplement.json");
        requireHash(completePrivateArgumentResult,DP12_COMPLETE_PRIVATE_ARGUMENT_RESULT_SUPPLEMENT_SHA256,"DP12_NativeCompletePrivateArgumentResultSupplement.json");
        Map<String,Object> completePrivateArgumentResultCorrection=object(Json.parse(completePrivateArgumentResult));
        require("AIC.DesignEvidenceSupplement/1".equals(completePrivateArgumentResultCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(completePrivateArgumentResultCorrection.get("basis_handoff_sha256")),"Invalid supplemental identity: DP12_NativeCompletePrivateArgumentResultSupplement.json");
        for(Object raw:Json.array(completePrivateArgumentResultCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"Supplemental design basis mismatch: DP12_NativeCompletePrivateArgumentResultSupplement.json");}
        require(hashes.putIfAbsent("DP12_NativeCompletePrivateArgumentResultSupplement.json",DP12_COMPLETE_PRIVATE_ARGUMENT_RESULT_SUPPLEMENT_SHA256)==null,"Duplicate supplemental design evidence: DP12_NativeCompletePrivateArgumentResultSupplement.json");
        byte[] objectSymbolDefinition=source.apply("DP14_ObjectSymbolDefinitionSupplement.json");
        requireHash(objectSymbolDefinition,DP14_OBJECT_SYMBOL_DEFINITION_SUPPLEMENT_SHA256,"DP14 special symbol definition evidence supplement");
        Map<String,Object> objectSymbolCorrection=object(Json.parse(objectSymbolDefinition));
        require("AIC.DesignEvidenceSupplement/1".equals(objectSymbolCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(objectSymbolCorrection.get("basis_handoff_sha256")),"Invalid DP14 special symbol definition supplement identity");
        for(Object raw:Json.array(objectSymbolCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"DP14 special symbol definition evidence basis mismatch");}
        Map<String,Object> objectSymbolSchema=object(objectSymbolCorrection.get("new_schema"));
        require("docs/r8-design/DP14_FinalFormatRecords.r3.schema.json".equals(objectSymbolSchema.get("path")),"DP14 special symbol definition schema path mismatch");
        String objectSymbolHash=Json.text(objectSymbolSchema.get("sha256"));require(objectSymbolHash.matches("[0-9a-f]{64}"),"DP14 special symbol definition schema hash absent");
        require(hashes.putIfAbsent("DP14_FinalFormatRecords.r3.schema.json",objectSymbolHash)==null,"Duplicate DP14 special symbol definition schema");
        require(hashes.putIfAbsent("DP14_ObjectSymbolDefinitionSupplement.json",DP14_OBJECT_SYMBOL_DEFINITION_SUPPLEMENT_SHA256)==null,"Duplicate DP14 special symbol definition supplement");
        byte[] privateCallReceipt=source.apply("DP15_PrivateCallReceiptSupplement.json");
        requireHash(privateCallReceipt,DP15_PRIVATE_CALL_RECEIPT_SUPPLEMENT_SHA256,"DP15 protected private-call receipt material supplement");
        Map<String,Object> privateCallReceiptCorrection=object(Json.parse(privateCallReceipt));
        require("AIC.DesignEvidenceSupplement/1".equals(privateCallReceiptCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(privateCallReceiptCorrection.get("basis_handoff_sha256"))&&"ADOPTED_CONSTRUCTION_CORRECTION".equals(privateCallReceiptCorrection.get("state")),"Invalid DP15 private-call receipt supplement identity");
        for(Object raw:Json.array(privateCallReceiptCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"DP15 private-call receipt basis mismatch");}
        require(hashes.putIfAbsent("DP15_PrivateCallReceiptSupplement.json",DP15_PRIVATE_CALL_RECEIPT_SUPPLEMENT_SHA256)==null,"Duplicate DP15 private-call receipt supplement");
        byte[] serviceTerminalTransport=source.apply("DP15_ServiceTerminalTransportSupplement.json");
        requireHash(serviceTerminalTransport,DP15_SERVICE_TERMINAL_TRANSPORT_SUPPLEMENT_SHA256,"DP15 protected service terminal transport supplement");
        Map<String,Object> serviceTerminalCorrection=object(Json.parse(serviceTerminalTransport));
        require("AIC.DesignEvidenceSupplement/1".equals(serviceTerminalCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(serviceTerminalCorrection.get("basis_handoff_sha256"))&&"ADOPTED_CONSTRUCTION_CORRECTION".equals(serviceTerminalCorrection.get("state")),"Invalid DP15 service terminal transport supplement identity");
        for(Object raw:Json.array(serviceTerminalCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"DP15 service terminal transport basis mismatch");}
        require(hashes.putIfAbsent("DP15_ServiceTerminalTransportSupplement.json",DP15_SERVICE_TERMINAL_TRANSPORT_SUPPLEMENT_SHA256)==null,"Duplicate DP15 service terminal transport supplement");
        byte[] serviceTerminalReceiptRoles=source.apply("DP15_ServiceTerminalReceiptRolesSupplement.json");
        requireHash(serviceTerminalReceiptRoles,DP15_SERVICE_TERMINAL_RECEIPT_ROLES_SUPPLEMENT_SHA256,"DP15 service terminal receipt role supplement");
        Map<String,Object> serviceTerminalRoleCorrection=object(Json.parse(serviceTerminalReceiptRoles));
        require("AIC.DesignEvidenceSupplement/1".equals(serviceTerminalRoleCorrection.get("schema"))&&SUPPLEMENT_BASIS_HANDOFF_SHA256.equals(serviceTerminalRoleCorrection.get("basis_handoff_sha256"))&&"ADOPTED_CONSTRUCTION_CORRECTION".equals(serviceTerminalRoleCorrection.get("state")),"Invalid DP15 service terminal receipt role supplement identity");
        for(Object raw:Json.array(serviceTerminalRoleCorrection.get("original_refs"))){Map<String,Object> original=object(raw);String path=Json.text(original.get("path"));require(path.startsWith("docs/r8-design/")&&original.get("sha256").equals(hashes.get(path.substring("docs/r8-design/".length()))),"DP15 service terminal receipt role basis mismatch");}
        require(hashes.putIfAbsent("DP15_ServiceTerminalReceiptRolesSupplement.json",DP15_SERVICE_TERMINAL_RECEIPT_ROLES_SUPPLEMENT_SHA256)==null,"Duplicate DP15 service terminal receipt role supplement");
        // The reissued handoff separately pins the current design ledger. Its original
        // preparation snapshot remains in the historical manifest.
        String currentLedger = Json.text(handoffDto.get("design_ledger_sha256"));
        require(hashes.containsKey("DesignLedger.jsonl") && currentLedger.matches("[0-9a-f]{64}"), "Current design ledger pin unavailable");
        hashes.put("DesignLedger.jsonl", currentLedger);
        return Map.copyOf(hashes);
    }

    private R8Product() {
        assetHashes = loadAssetHashes(R8Product::readResource);

        Map<String,Object> profiles = objectAsset("DP01_ProfileRegistry.json");
        Map<Target,TargetProfile> targetMap = new EnumMap<>(Target.class);
        Map<String,Map<String,Object>> targetBindings = index(linesAsset("DP24_FinalTargetRegistry.jsonl"), "id");
        require(targetBindings.size() == Target.values().length, "Target binding population mismatch");
        for (Object value : Json.array(profiles.get("target_profiles"))) {
            Map<String,Object> row = object(value);
            Target id = Target.from(Json.text(row.get("id")));
            Map<String,Object> binding = targetBindings.get(id.id);
            require(binding != null && row.get("version").equals(binding.get("version")), "Target version binding mismatch");
            String format = Json.text(object(row.get("object_format")).get("family"));
            TargetProfile profile = new TargetProfile(id, Json.text(row.get("version")), Json.text(row.get("os")),
                    Json.text(row.get("architecture")), Json.text(row.get("abi")), format,
                    strings(row.get("features_required")), row, binding);
            require(targetMap.putIfAbsent(id, profile) == null, "Duplicate target profile");
        }
        require(targetMap.size() == Target.values().length, "Missing target profile");
        targets = Collections.unmodifiableMap(targetMap);

        Map<Host,HostProfile> hostMap = new EnumMap<>(Host.class);
        Map<String,Map<String,Object>> hostBindings = index(linesAsset("DP24_FinalHostRegistry.jsonl"), "id");
        require(hostBindings.size() == Host.values().length, "Host binding population mismatch");
        for (Object value : Json.array(profiles.get("host_profiles"))) {
            Map<String,Object> row = object(value);
            Host id = Host.from(Json.text(row.get("id")));
            Map<String,Object> binding = hostBindings.get(id.id);
            require(binding != null && row.get("version").equals(binding.get("version")), "Host version binding mismatch");
            require(hostMap.putIfAbsent(id, new HostProfile(id, Json.text(row.get("version")), row, binding)) == null,
                    "Duplicate host profile");
        }
        require(hostMap.size() == Host.values().length, "Missing host profile");
        hosts = Collections.unmodifiableMap(hostMap);

        Map<String,Capability> capabilityMap = new LinkedHashMap<>();
        Map<String,Capability> opcodeMap = new LinkedHashMap<>();
        Map<String,Capability> typeMap = new LinkedHashMap<>();
        int routeCells = 0;
        for (Map<String,Object> row : linesAsset("DP24_FinalCapabilityBindings.jsonl")) {
            String id = Json.text(row.get("id"));
            boolean typeCapability = "TYPE_CAPABILITY".equals(row.get("kind"));
            require(typeCapability || "OPERATION_CAPABILITY".equals(row.get("kind")), "Unknown capability kind");
            String typeKind = typeCapability ? Json.text(row.get("type_kind")) : null;
            Set<String> ops = typeCapability ? Set.of() : strings(row.get("op_ids"));
            boolean mandatory = Boolean.TRUE.equals(row.get("mandatory"));
            require(mandatory, "Unadopted required capability: " + id);
            Map<Target,Map<String,Route>> allRoutes = new EnumMap<>(Target.class);
            Map<Target,Map<String,Object>> typeRoutes = new EnumMap<>(Target.class);
            for (Object targetValue : Json.array(row.get("target_routes"))) {
                Map<String,Object> routeGroup = object(targetValue);
                Target target = Target.from(Json.text(routeGroup.get("target")));
                if (typeCapability) {
                    require(routeGroup.containsKey("abi_type_ref") && typeRoutes.putIfAbsent(target, routeGroup) == null,
                            "Invalid type target route: " + id);
                    continue;
                }
                Map<String,Route> group = new LinkedHashMap<>();
                Object opRoutes = routeGroup.get("op_routes");
                if (opRoutes != null) for (Object routeValue : Json.array(opRoutes)) {
                    Map<String,Object> routeRow = object(routeValue);
                    String op = Json.text(routeRow.get("op_id"));
                    require(ops.contains(op), "Unexpected opcode route");
                    Route route = new Route(op, target, RouteMode.valueOf(Json.text(routeRow.get("design_mode"))), routeRow);
                    require(group.putIfAbsent(op, route) == null, "Duplicate opcode route");
                    routeCells++;
                }
                require(group.keySet().equals(ops), "Missing target opcode route: " + id + "/" + target.id);
                require(allRoutes.putIfAbsent(target, Map.copyOf(group)) == null, "Duplicate capability target route");
            }
            require((typeCapability ? typeRoutes.size() : allRoutes.size()) == Target.values().length,
                    "Capability target population mismatch");
            Capability capability = new Capability(id, mandatory, typeKind, ops,
                    Collections.unmodifiableMap(allRoutes), Collections.unmodifiableMap(typeRoutes));
            require(capabilityMap.putIfAbsent(id, capability) == null, "Duplicate capability");
            if (typeCapability) require(typeMap.putIfAbsent(typeKind, capability) == null, "Duplicate type capacity");
            for (String op : ops) require(opcodeMap.putIfAbsent(op, capability) == null, "Duplicate opcode membership");
        }
        require(capabilityMap.size() == 331 && opcodeMap.size() == 349 && typeMap.size() == 20 && routeCells == 2443,
                "Required capability population mismatch");
        capabilities = Map.copyOf(capabilityMap);
        opcodeCapabilities = Map.copyOf(opcodeMap);
        typeCapabilities = Map.copyOf(typeMap);
        Map<String,Map<String,Object>> formatBindings = index(linesAsset("DP24_FinalFormatRegistry.jsonl"), "id");
        require(formatBindings.size() == Format.values().length, "Format population mismatch");
        for (Format format : Format.values()) {
            Map<String,Object> binding = formatBindings.get(format.id);
            require(binding != null && format.wireName.equals(binding.get("wire_format"))
                    && format.wireVersion.equals(binding.get("wire_version")), "Format version mismatch");
        }
    }

    private static R8Product instance;

    static synchronized R8Product current() {
        if (instance == null) instance = new R8Product();
        return instance;
    }
    TargetProfile target(Target id) { return targets.get(id); }
    HostProfile host(Host id) { return hosts.get(id); }
    Set<String> opcodeIds() { return opcodeCapabilities.keySet(); }
    Map<String,Capability> capabilities() { return capabilities; }

    Map<String,Object> declaredTypeRoute(String kind, Target target) {
        Capability capability = typeCapabilities.get(kind);
        if (capability == null) throw new AicException("E_CAPABILITY_UNSUPPORTED", "Unknown R8 type kind: " + kind);
        return capability.typeRoutes.get(target);
    }

    Route declaredRoute(String opcode, Target target) {
        Capability capability = opcodeCapabilities.get(opcode);
        if (capability == null) throw new AicException("E_CAPABILITY_UNSUPPORTED", "Unknown R8 operation: " + opcode);
        Route route = capability.routes.get(target).get(opcode);
        if (route == null) throw new AicException("E_CAPABILITY_UNSUPPORTED", "Operation has no declared target route: " + opcode);
        return route;
    }

    Route requireImplementedRoute(String opcode, Target target, Set<String> implementedRouteIds) {
        Route route = declaredRoute(opcode, target);
        if (!implementedRouteIds.contains(opcode + "@" + target.id)) {
            throw new AicException("E_CAPABILITY_UNSUPPORTED", "Required operation route has no actual implementation: " + opcode + "@" + target.id);
        }
        return route;
    }

    byte[] asset(String name) {
        String expected = assetHashes.get(name);
        if (expected == null) throw new AicException("E_SCHEMA", "Unregistered design asset: " + name);
        byte[] bytes = readResource(name);
        requireHash(bytes, expected, name);
        return bytes;
    }

    Map<String,Object> objectAsset(String name) { return object(Json.parse(asset(name))); }
    List<Map<String,Object>> linesAsset(String name) { return jsonLines(asset(name)); }

    /** Exact immutable JSONL row identity without its terminal LF. */
    byte[] exactRowAsset(String name,String key,String value){
        byte[] source=asset(name),match=null;
        int start=0;
        for(int end=0;end<=source.length;end++){
            if(end<source.length&&source[end]!='\n')continue;
            if(end>start){
                byte[] row=java.util.Arrays.copyOfRange(source,start,end);
                if(value.equals(object(Json.parse(row)).get(key))){
                    require(match==null,"Ambiguous exact design row: "+name+"/"+value);
                    match=row;
                }
            }
            start=end+1;
        }
        require(match!=null,"Unknown exact design row: "+name+"/"+value);
        return match;
    }

    private static byte[] readResource(String name) {
        if (!name.matches("[A-Za-z0-9_.-]+")) throw new AicException("E_SCHEMA", "Invalid internal resource name");
        try (InputStream stream = R8Product.class.getResourceAsStream(RESOURCE_PREFIX + name)) {
            if (stream == null) throw new AicException("E_SCHEMA", "Missing frozen R8 product resource: " + name);
            byte[] bytes = stream.readNBytes(MAX_RESOURCE_BYTES + 1);
            if (bytes.length > MAX_RESOURCE_BYTES) throw new AicException("E_LIMIT", "R8 resource exceeds bound: " + name);
            return bytes;
        } catch (IOException e) {
            throw new AicException("E_INPUT", "Cannot read R8 product resource: " + name);
        }
    }

    private static void requireHash(byte[] bytes, String expected, String label) {
        require(Archive.sha256(bytes).equals(expected), "Digest mismatch in " + label);
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AicException("E_SCHEMA", message);
    }

    private static List<Map<String,Object>> jsonLines(byte[] bytes) {
        List<Map<String,Object>> rows = new ArrayList<>();
        int from = 0;
        for (int i = 0; i <= bytes.length; i++) {
            if (i == bytes.length || bytes[i] == '\n') {
                if (i > from) rows.add(object(Json.parse(java.util.Arrays.copyOfRange(bytes, from, i))));
                else if (i < bytes.length) throw new AicException("E_SCHEMA", "Empty R8 resource row");
                from = i + 1;
            }
        }
        return List.copyOf(rows);
    }

    private static Map<String,Map<String,Object>> index(List<Map<String,Object>> rows, String key) {
        Map<String,Map<String,Object>> byId = new LinkedHashMap<>();
        for (Map<String,Object> row : rows) {
            String id = Json.text(row.get(key));
            require(byId.putIfAbsent(id, row) == null, "Duplicate registry identity: " + id);
        }
        return Map.copyOf(byId);
    }

    private static Set<String> strings(Object value) {
        LinkedHashSet<String> values = new LinkedHashSet<>();
        for (Object item : Json.array(value)) require(values.add(Json.text(item)), "Duplicate registry member");
        return Collections.unmodifiableSet(values);
    }

    @SuppressWarnings("unchecked")
    private static Map<String,Object> object(Object value) {
        return (Map<String,Object>) freeze(Json.object(value));
    }

    private static Object freeze(Object value) {
        if (value instanceof Map<?,?> input) {
            Map<String,Object> map = new LinkedHashMap<>();
            for (Map.Entry<?,?> entry : input.entrySet()) map.put((String) entry.getKey(), freeze(entry.getValue()));
            return Collections.unmodifiableMap(map);
        }
        if (value instanceof List<?> input) {
            List<Object> list = new ArrayList<>(input.size());
            for (Object item : input) list.add(freeze(item));
            return Collections.unmodifiableList(list);
        }
        return value;
    }
}
