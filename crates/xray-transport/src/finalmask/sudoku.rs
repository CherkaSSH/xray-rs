//! Sudoku TCP mask (`sudoku`).

#![allow(non_snake_case)]
//!
//! Pure random scattering and packed 6-bit transport of the upstream
//! `transport/internet/finalmask/sudoku` package, including the deterministic
//! SHA-256 seeded Go `math/rand` table shuffle.

use rand::{Rng, SeedableRng, rngs::StdRng};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_common::{
    AsyncStream, BoxedStream, PacketConn, RawBypassHandle, Result, UdpPacket, XrayError,
};

type SResult<T> = std::result::Result<T, String>;

const PERM4: [[u8; 4]; 24] = [
    [0, 1, 2, 3],
    [0, 1, 3, 2],
    [0, 2, 1, 3],
    [0, 2, 3, 1],
    [0, 3, 1, 2],
    [0, 3, 2, 1],
    [1, 0, 2, 3],
    [1, 0, 3, 2],
    [1, 2, 0, 3],
    [1, 2, 3, 0],
    [1, 3, 0, 2],
    [1, 3, 2, 0],
    [2, 0, 1, 3],
    [2, 0, 3, 1],
    [2, 1, 0, 3],
    [2, 1, 3, 0],
    [2, 3, 0, 1],
    [2, 3, 1, 0],
    [3, 0, 1, 2],
    [3, 0, 2, 1],
    [3, 1, 0, 2],
    [3, 1, 2, 0],
    [3, 2, 0, 1],
    [3, 2, 1, 0],
];

// Go math/rand rngCooked table (rng.go), required to reproduce the exact
// `rand.New(rand.NewSource(seed)).Shuffle(288)` password table order.
const RNG_COOKED: [i64; 607] = [
    -4181792142133755926,
    -4576982950128230565,
    1395769623340756751,
    5333664234075297259,
    -6347679516498800754,
    9033628115061424579,
    7143218595135194537,
    4812947590706362721,
    7937252194349799378,
    5307299880338848416,
    8209348851763925077,
    -7107630437535961764,
    4593015457530856296,
    8140875735541888011,
    -5903942795589686782,
    -603556388664454774,
    -7496297993371156308,
    113108499721038619,
    4569519971459345583,
    -4160538177779461077,
    -6835753265595711384,
    -6507240692498089696,
    6559392774825876886,
    7650093201692370310,
    7684323884043752161,
    -8965504200858744418,
    -2629915517445760644,
    271327514973697897,
    -6433985589514657524,
    1065192797246149621,
    3344507881999356393,
    -4763574095074709175,
    7465081662728599889,
    1014950805555097187,
    -4773931307508785033,
    -5742262670416273165,
    2418672789110888383,
    5796562887576294778,
    4484266064449540171,
    3738982361971787048,
    -4699774852342421385,
    10530508058128498,
    -589538253572429690,
    -6598062107225984180,
    8660405965245884302,
    10162832508971942,
    -2682657355892958417,
    7031802312784620857,
    6240911277345944669,
    831864355460801054,
    -1218937899312622917,
    2116287251661052151,
    2202309800992166967,
    9161020366945053561,
    4069299552407763864,
    4936383537992622449,
    457351505131524928,
    -8881176990926596454,
    -6375600354038175299,
    -7155351920868399290,
    4368649989588021065,
    887231587095185257,
    -3659780529968199312,
    -2407146836602825512,
    5616972787034086048,
    -751562733459939242,
    1686575021641186857,
    -5177887698780513806,
    -4979215821652996885,
    -1375154703071198421,
    5632136521049761902,
    -8390088894796940536,
    -193645528485698615,
    -5979788902190688516,
    -4907000935050298721,
    -285522056888777828,
    -2776431630044341707,
    1679342092332374735,
    6050638460742422078,
    -2229851317345194226,
    -1582494184340482199,
    5881353426285907985,
    812786550756860885,
    4541845584483343330,
    -6497901820577766722,
    4980675660146853729,
    -4012602956251539747,
    -329088717864244987,
    -2896929232104691526,
    1495812843684243920,
    -2153620458055647789,
    7370257291860230865,
    -2466442761497833547,
    4706794511633873654,
    -1398851569026877145,
    8549875090542453214,
    -9189721207376179652,
    -7894453601103453165,
    7297902601803624459,
    1011190183918857495,
    -6985347000036920864,
    5147159997473910359,
    -8326859945294252826,
    2659470849286379941,
    6097729358393448602,
    -7491646050550022124,
    -5117116194870963097,
    -896216826133240300,
    -745860416168701406,
    5803876044675762232,
    -787954255994554146,
    -3234519180203704564,
    -4507534739750823898,
    -1657200065590290694,
    505808562678895611,
    -4153273856159712438,
    -8381261370078904295,
    572156825025677802,
    1791881013492340891,
    3393267094866038768,
    -5444650186382539299,
    2352769483186201278,
    -7930912453007408350,
    -325464993179687389,
    -3441562999710612272,
    -6489413242825283295,
    5092019688680754699,
    -227247482082248967,
    4234737173186232084,
    5027558287275472836,
    4635198586344772304,
    -536033143587636457,
    5907508150730407386,
    -8438615781380831356,
    972392927514829904,
    -3801314342046600696,
    -4064951393885491917,
    -174840358296132583,
    2407211146698877100,
    -1640089820333676239,
    3940796514530962282,
    -5882197405809569433,
    3095313889586102949,
    -1818050141166537098,
    5832080132947175283,
    7890064875145919662,
    8184139210799583195,
    -8073512175445549678,
    -7758774793014564506,
    -4581724029666783935,
    3516491885471466898,
    -8267083515063118116,
    6657089965014657519,
    5220884358887979358,
    1796677326474620641,
    5340761970648932916,
    1147977171614181568,
    5066037465548252321,
    2574765911837859848,
    1085848279845204775,
    -5873264506986385449,
    6116438694366558490,
    2107701075971293812,
    -7420077970933506541,
    2469478054175558874,
    -1855128755834809824,
    -5431463669011098282,
    -9038325065738319171,
    -6966276280341336160,
    7217693971077460129,
    -8314322083775271549,
    7196649268545224266,
    -3585711691453906209,
    -5267827091426810625,
    8057528650917418961,
    -5084103596553648165,
    -2601445448341207749,
    -7850010900052094367,
    6527366231383600011,
    3507654575162700890,
    9202058512774729859,
    1954818376891585542,
    -2582991129724600103,
    8299563319178235687,
    -5321504681635821435,
    7046310742295574065,
    -2376176645520785576,
    -7650733936335907755,
    8850422670118399721,
    3631909142291992901,
    5158881091950831288,
    -6340413719511654215,
    4763258931815816403,
    6280052734341785344,
    -4979582628649810958,
    2043464728020827976,
    -2678071570832690343,
    4562580375758598164,
    5495451168795427352,
    -7485059175264624713,
    553004618757816492,
    6895160632757959823,
    -989748114590090637,
    7139506338801360852,
    -672480814466784139,
    5535668688139305547,
    2430933853350256242,
    -3821430778991574732,
    -1063731997747047009,
    -3065878205254005442,
    7632066283658143750,
    6308328381617103346,
    3681878764086140361,
    3289686137190109749,
    6587997200611086848,
    244714774258135476,
    -5143583659437639708,
    8090302575944624335,
    2945117363431356361,
    -8359047641006034763,
    3009039260312620700,
    -793344576772241777,
    401084700045993341,
    -1968749590416080887,
    4707864159563588614,
    -3583123505891281857,
    -3240864324164777915,
    -5908273794572565703,
    -3719524458082857382,
    -5281400669679581926,
    8118566580304798074,
    3839261274019871296,
    7062410411742090847,
    -8481991033874568140,
    6027994129690250817,
    -6725542042704711878,
    -2971981702428546974,
    -7854441788951256975,
    8809096399316380241,
    6492004350391900708,
    2462145737463489636,
    -8818543617934476634,
    -5070345602623085213,
    -8961586321599299868,
    -3758656652254704451,
    -8630661632476012791,
    6764129236657751224,
    -709716318315418359,
    -3403028373052861600,
    -8838073512170985897,
    -3999237033416576341,
    -2920240395515973663,
    -2073249475545404416,
    368107899140673753,
    -6108185202296464250,
    -6307735683270494757,
    4782583894627718279,
    6718292300699989587,
    8387085186914375220,
    3387513132024756289,
    4654329375432538231,
    -292704475491394206,
    -3848998599978456535,
    7623042350483453954,
    7725442901813263321,
    9186225467561587250,
    -5132344747257272453,
    -6865740430362196008,
    2530936820058611833,
    1636551876240043639,
    -3658707362519810009,
    1452244145334316253,
    -7161729655835084979,
    -7943791770359481772,
    9108481583171221009,
    -3200093350120725999,
    5007630032676973346,
    2153168792952589781,
    6720334534964750538,
    -3181825545719981703,
    3433922409283786309,
    2285479922797300912,
    3110614940896576130,
    -2856812446131932915,
    -3804580617188639299,
    7163298419643543757,
    4891138053923696990,
    580618510277907015,
    1684034065251686769,
    4429514767357295841,
    -8893025458299325803,
    -8103734041042601133,
    7177515271653460134,
    4589042248470800257,
    -1530083407795771245,
    143607045258444228,
    246994305896273627,
    -8356954712051676521,
    6473547110565816071,
    3092379936208876896,
    2058427839513754051,
    -4089587328327907870,
    8785882556301281247,
    -3074039370013608197,
    -637529855400303673,
    6137678347805511274,
    -7152924852417805802,
    5708223427705576541,
    -3223714144396531304,
    4358391411789012426,
    325123008708389849,
    6837621693887290924,
    4843721905315627004,
    -3212720814705499393,
    -3825019837890901156,
    4602025990114250980,
    1044646352569048800,
    9106614159853161675,
    -8394115921626182539,
    -4304087667751778808,
    2681532557646850893,
    3681559472488511871,
    -3915372517896561773,
    -2889241648411946534,
    -6564663803938238204,
    -8060058171802589521,
    581945337509520675,
    3648778920718647903,
    -4799698790548231394,
    -7602572252857820065,
    220828013409515943,
    -1072987336855386047,
    4287360518296753003,
    -4633371852008891965,
    5513660857261085186,
    -2258542936462001533,
    -8744380348503999773,
    8746140185685648781,
    228500091334420247,
    1356187007457302238,
    3019253992034194581,
    3152601605678500003,
    -8793219284148773595,
    5559581553696971176,
    4916432985369275664,
    -8559797105120221417,
    -5802598197927043732,
    2868348622579915573,
    -7224052902810357288,
    -5894682518218493085,
    2587672709781371173,
    -7706116723325376475,
    3092343956317362483,
    -5561119517847711700,
    972445599196498113,
    -1558506600978816441,
    1708913533482282562,
    -2305554874185907314,
    -6005743014309462908,
    -6653329009633068701,
    -483583197311151195,
    2488075924621352812,
    -4529369641467339140,
    -4663743555056261452,
    2997203966153298104,
    1282559373026354493,
    240113143146674385,
    8665713329246516443,
    628141331766346752,
    -4651421219668005332,
    -7750560848702540400,
    7596648026010355826,
    -3132152619100351065,
    7834161864828164065,
    7103445518877254909,
    4390861237357459201,
    -4780718172614204074,
    -319889632007444440,
    622261699494173647,
    -3186110786557562560,
    -8718967088789066690,
    -1948156510637662747,
    -8212195255998774408,
    -7028621931231314745,
    2623071828615234808,
    -4066058308780939700,
    -5484966924888173764,
    -6683604512778046238,
    -6756087640505506466,
    5256026990536851868,
    7841086888628396109,
    6640857538655893162,
    -8021284697816458310,
    -7109857044414059830,
    -1689021141511844405,
    -4298087301956291063,
    -4077748265377282003,
    -998231156719803476,
    2719520354384050532,
    9132346697815513771,
    4332154495710163773,
    -2085582442760428892,
    6994721091344268833,
    -2556143461985726874,
    -8567931991128098309,
    59934747298466858,
    -3098398008776739403,
    -265597256199410390,
    2332206071942466437,
    -7522315324568406181,
    3154897383618636503,
    -7585605855467168281,
    -6762850759087199275,
    197309393502684135,
    -8579694182469508493,
    2543179307861934850,
    4350769010207485119,
    -4468719947444108136,
    -7207776534213261296,
    -1224312577878317200,
    4287946071480840813,
    8362686366770308971,
    6486469209321732151,
    -5605644191012979782,
    -1669018511020473564,
    4450022655153542367,
    -7618176296641240059,
    -3896357471549267421,
    -4596796223304447488,
    -6531150016257070659,
    -8982326463137525940,
    -4125325062227681798,
    -1306489741394045544,
    -8338554946557245229,
    5329160409530630596,
    7790979528857726136,
    4955070238059373407,
    -4304834761432101506,
    -6215295852904371179,
    3007769226071157901,
    -6753025801236972788,
    8928702772696731736,
    7856187920214445904,
    -4748497451462800923,
    7900176660600710914,
    -7082800908938549136,
    -6797926979589575837,
    -6737316883512927978,
    4186670094382025798,
    1883939007446035042,
    -414705992779907823,
    3734134241178479257,
    4065968871360089196,
    6953124200385847784,
    -7917685222115876751,
    -7585632937840318161,
    -5567246375906782599,
    -5256612402221608788,
    3106378204088556331,
    -2894472214076325998,
    4565385105440252958,
    1979884289539493806,
    -6891578849933910383,
    3783206694208922581,
    8464961209802336085,
    2843963751609577687,
    3030678195484896323,
    -4429654462759003204,
    4459239494808162889,
    402587895800087237,
    8057891408711167515,
    4541888170938985079,
    1042662272908816815,
    -3666068979732206850,
    2647678726283249984,
    2144477441549833761,
    -3417019821499388721,
    -2105601033380872185,
    5916597177708541638,
    -8760774321402454447,
    8833658097025758785,
    5970273481425315300,
    563813119381731307,
    -6455022486202078793,
    1598828206250873866,
    -4016978389451217698,
    -2988328551145513985,
    -6071154634840136312,
    8469693267274066490,
    125672920241807416,
    -3912292412830714870,
    -2559617104544284221,
    -486523741806024092,
    -4735332261862713930,
    5923302823487327109,
    -9082480245771672572,
    -1808429243461201518,
    7990420780896957397,
    4317817392807076702,
    3625184369705367340,
    -6482649271566653105,
    -3480272027152017464,
    -3225473396345736649,
    -368878695502291645,
    -3981164001421868007,
    -8522033136963788610,
    7609280429197514109,
    3020985755112334161,
    -2572049329799262942,
    2635195723621160615,
    5144520864246028816,
    -8188285521126945980,
    1567242097116389047,
    8172389260191636581,
    -2885551685425483535,
    -7060359469858316883,
    -6480181133964513127,
    -7317004403633452381,
    6011544915663598137,
    5932255307352610768,
    2241128460406315459,
    -8327867140638080220,
    3094483003111372717,
    4583857460292963101,
    9079887171656594975,
    -384082854924064405,
    -3460631649611717935,
    4225072055348026230,
    -7385151438465742745,
    3801620336801580414,
    -399845416774701952,
    -7446754431269675473,
    7899055018877642622,
    5421679761463003041,
    5521102963086275121,
    -4975092593295409910,
    8735487530905098534,
    -7462844945281082830,
    -2080886987197029914,
    -1000715163927557685,
    -4253840471931071485,
    -5828896094657903328,
    6424174453260338141,
    359248545074932887,
    -5949720754023045210,
    -2426265837057637212,
    3030918217665093212,
    -9077771202237461772,
    -3186796180789149575,
    740416251634527158,
    -2142944401404840226,
    6951781370868335478,
    399922722363687927,
    -8928469722407522623,
    -1378421100515597285,
    -8343051178220066766,
    -3030716356046100229,
    -8811767350470065420,
    9026808440365124461,
    6440783557497587732,
    4615674634722404292,
    539897290441580544,
    2096238225866883852,
    8751955639408182687,
    -7316147128802486205,
    7381039757301768559,
    6157238513393239656,
    -1473377804940618233,
    8629571604380892756,
    5280433031239081479,
    7101611890139813254,
    2479018537985767835,
    7169176924412769570,
    -1281305539061572506,
    -7865612307799218120,
    2278447439451174845,
    3625338785743880657,
    6477479539006708521,
    8976185375579272206,
    -3712000482142939688,
    1326024180520890843,
    7537449876596048829,
    5464680203499696154,
    3189671183162196045,
    6346751753565857109,
    -8982212049534145501,
    -6127578587196093755,
    -245039190118465649,
    -6320577374581628592,
    7208698530190629697,
    7276901792339343736,
    -7490986807540332668,
    4133292154170828382,
    2918308698224194548,
    -7703910638917631350,
    -3929437324238184044,
    -4300543082831323144,
    -6344160503358350167,
    5896236396443472108,
    -758328221503023383,
    -1894351639983151068,
    -307900319840287220,
    -6278469401177312761,
    -2171292963361310674,
    8382142935188824023,
    9103922860780351547,
    4152330101494654406,
];

const RNG_LEN: usize = 607;
const RNG_TAP: usize = 273;
const INT32MAX: i64 = (1 << 31) - 1;

struct GoRand {
    tap: usize,
    feed: usize,
    vec: [i64; RNG_LEN],
}

fn seedrand(x: i32) -> i32 {
    const A: i32 = 48271;
    const Q: i32 = 44488;
    const R: i32 = 3399;
    let hi = x / Q;
    let lo = x % Q;
    let mut v = ((A as i64) * (lo as i64) - (R as i64) * (hi as i64)) as i32;
    if v < 0 {
        v += INT32MAX as i32;
    }
    v
}

impl GoRand {
    fn new(seed: i64) -> Self {
        let mut rng = Self {
            tap: 0,
            feed: RNG_LEN - RNG_TAP,
            vec: [0; RNG_LEN],
        };
        let mut seed = seed % INT32MAX;
        if seed < 0 {
            seed += INT32MAX;
        }
        if seed == 0 {
            seed = 89482311;
        }
        let mut x = seed as i32;
        for i in -20..RNG_LEN as i32 {
            x = seedrand(x);
            if i >= 0 {
                let mut u = (x as i64) << 40;
                x = seedrand(x);
                u ^= (x as i64) << 20;
                x = seedrand(x);
                u ^= x as i64;
                u ^= RNG_COOKED[i as usize];
                rng.vec[i as usize] = u;
            }
        }
        rng
    }

    fn uint64(&mut self) -> u64 {
        self.tap = if self.tap == 0 {
            RNG_LEN - 1
        } else {
            self.tap - 1
        };
        self.feed = if self.feed == 0 {
            RNG_LEN - 1
        } else {
            self.feed - 1
        };
        let x = self.vec[self.feed].wrapping_add(self.vec[self.tap]);
        self.vec[self.feed] = x;
        x as u64
    }

    fn int63(&mut self) -> i64 {
        (self.uint64() & 0x7fff_ffff_ffff_ffff) as i64
    }

    fn uint32(&mut self) -> u32 {
        (self.int63() >> 31) as u32
    }

    fn int31n(&mut self, n: i32) -> i32 {
        let mut v = self.uint32();
        let mut prod = v as u64 * n as u64;
        let mut low = prod as u32;
        if low < n as u32 {
            let thresh = 0u32.wrapping_sub(n as u32) % n as u32;
            while low < thresh {
                v = self.uint32();
                prod = v as u64 * n as u64;
                low = prod as u32;
            }
        }
        (prod >> 32) as i32
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        let mut i = slice.len() as i64 - 1;
        while i > 0 {
            let j = self.int31n((i + 1) as i32) as usize;
            slice.swap(i as usize, j);
            i -= 1;
        }
    }
}

#[derive(Clone, Debug)]
enum LayoutKind {
    Ascii,
    Entropy,
    Custom {
        x_mask: u8,
        x_bits: [u8; 2],
        p_bits: [u8; 2],
        v_bits: [u8; 4],
    },
}

#[derive(Clone, Debug)]
struct ByteLayout {
    hint_mask: u8,
    hint_value: u8,
    pad_marker: u8,
    padding_pool: Vec<u8>,
    kind: LayoutKind,
}

impl ByteLayout {
    fn is_hint(&self, b: u8) -> bool {
        if (b & self.hint_mask) == self.hint_value {
            return true;
        }
        self.hint_mask == 0x40 && b == b'\n'
    }

    fn encode_group(&self, group: u8) -> u8 {
        self.encode_group_drop(group, None)
    }

    fn encode_hint(&self, group: u8) -> u8 {
        self.encode_group(group)
    }

    fn encode_group_drop(&self, group: u8, drop_x: Option<usize>) -> u8 {
        match &self.kind {
            LayoutKind::Ascii => {
                let b = 0x40 | (group & 0x3f);
                if b == 0x7f { b'\n' } else { b }
            }
            LayoutKind::Entropy => {
                let v = group & 0x3f;
                ((v & 0x30) << 1) | (v & 0x0f)
            }
            LayoutKind::Custom {
                x_mask,
                x_bits,
                p_bits,
                v_bits,
            } => {
                let mut out = *x_mask;
                if let Some(drop) = drop_x {
                    out &= !(1 << x_bits[drop]);
                }
                let val = (group >> 4) & 0x03;
                let pos = group & 0x0f;
                if (val & 0x02) != 0 {
                    out |= 1 << p_bits[0];
                }
                if (val & 0x01) != 0 {
                    out |= 1 << p_bits[1];
                }
                for (i, bit) in v_bits.iter().enumerate() {
                    if (pos >> (3 - i as u8)) & 0x01 == 1 {
                        out |= 1 << *bit;
                    }
                }
                out
            }
        }
    }

    fn decode_group(&self, b: u8) -> Option<u8> {
        match &self.kind {
            LayoutKind::Ascii => {
                if b == b'\n' {
                    return Some(0x3f);
                }
                if (b & 0x40) == 0 {
                    return None;
                }
                Some(b & 0x3f)
            }
            LayoutKind::Entropy => {
                if (b & 0x90) != 0 {
                    return None;
                }
                Some(((b >> 1) & 0x30) | (b & 0x0f))
            }
            LayoutKind::Custom {
                x_mask,
                p_bits,
                v_bits,
                ..
            } => {
                if (b & *x_mask) != *x_mask {
                    return None;
                }
                let mut val = 0u8;
                let mut pos = 0u8;
                if b & (1 << p_bits[0]) != 0 {
                    val |= 0x02;
                }
                if b & (1 << p_bits[1]) != 0 {
                    val |= 0x01;
                }
                for (i, bit) in v_bits.iter().enumerate() {
                    if b & (1 << *bit) != 0 {
                        pos |= 1 << (3 - i as u8);
                    }
                }
                Some(((val & 0x03) << 4) | (pos & 0x0f))
            }
        }
    }
}

fn ascii_layout() -> ByteLayout {
    let padding: Vec<u8> = (0..32).map(|i| 0x20 + i as u8).collect();
    ByteLayout {
        hint_mask: 0x40,
        hint_value: 0x40,
        pad_marker: 0x3f,
        padding_pool: padding,
        kind: LayoutKind::Ascii,
    }
}

fn entropy_layout() -> ByteLayout {
    let mut padding = Vec::with_capacity(16);
    for i in 0..8u8 {
        padding.push(0x80 + i);
        padding.push(0x10 + i);
    }
    ByteLayout {
        hint_mask: 0x90,
        hint_value: 0x00,
        pad_marker: 0x80,
        padding_pool: padding,
        kind: LayoutKind::Entropy,
    }
}

fn normalize_custom_table(pattern: &str) -> SResult<String> {
    let cleaned: String = pattern
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| *c != ' ')
        .collect();
    if cleaned.len() != 8 {
        return Err(format!(
            "customTable must be 8 chars, got {}",
            cleaned.len()
        ));
    }
    let (mut x, mut p, mut v) = (0, 0, 0);
    for ch in cleaned.chars() {
        match ch {
            'x' => x += 1,
            'p' => p += 1,
            'v' => v += 1,
            other => return Err(format!("customTable has invalid char {other:?}")),
        }
    }
    if x != 2 || p != 2 || v != 4 {
        return Err("customTable must contain exactly 2 x, 2 p and 4 v".into());
    }
    Ok(cleaned)
}

fn custom_layout(pattern: &str) -> SResult<ByteLayout> {
    let pattern = normalize_custom_table(pattern)?;
    let mut x_bits = Vec::new();
    let mut p_bits = Vec::new();
    let mut v_bits = Vec::new();
    for (i, c) in pattern.chars().enumerate() {
        let bit = 7 - i as u8;
        match c {
            'x' => x_bits.push(bit),
            'p' => p_bits.push(bit),
            'v' => v_bits.push(bit),
            _ => {}
        }
    }
    let mut x_mask = 0u8;
    for bit in &x_bits {
        x_mask |= 1 << *bit;
    }
    let x_bits_arr = [x_bits[0], x_bits[1]];
    let p_bits_arr = [p_bits[0], p_bits[1]];
    let v_bits_arr = [v_bits[0], v_bits[1], v_bits[2], v_bits[3]];
    let temp = ByteLayout {
        hint_mask: x_mask,
        hint_value: x_mask,
        pad_marker: 0,
        padding_pool: Vec::new(),
        kind: LayoutKind::Custom {
            x_mask,
            x_bits: x_bits_arr,
            p_bits: p_bits_arr,
            v_bits: v_bits_arr,
        },
    };
    let mut padding_set = std::collections::HashSet::new();
    let mut padding = Vec::new();
    for drop in 0..x_bits_arr.len() {
        for val in 0..4u8 {
            for pos in 0..16u8 {
                let group = (val << 4) | pos;
                let b = temp.encode_group_drop(group, Some(drop));
                if b.count_ones() >= 5 && padding_set.insert(b) {
                    padding.push(b);
                }
            }
        }
    }
    padding.sort_unstable();
    if padding.is_empty() {
        return Err("customTable produced empty padding pool".into());
    }
    let pad_marker = padding[0];
    Ok(ByteLayout {
        pad_marker,
        padding_pool: padding,
        ..temp
    })
}

fn normalize_ascii(mode: &str) -> SResult<String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "" | "entropy" | "prefer_entropy" => Ok("prefer_entropy".into()),
        "ascii" | "prefer_ascii" => Ok("prefer_ascii".into()),
        _ => Err(format!("invalid sudoku ascii mode: {mode}")),
    }
}

struct Table {
    encode: Vec<Vec<[u8; 4]>>,
    decode: HashMap<u32, u8>,
    layout: ByteLayout,
}

fn pack_key(input: [u8; 4]) -> u32 {
    u32::from(input[0]) << 24
        | u32::from(input[1]) << 16
        | u32::from(input[2]) << 8
        | u32::from(input[3])
}

fn sort4(mut input: [u8; 4]) -> [u8; 4] {
    if input[0] > input[1] {
        input.swap(0, 1);
    }
    if input[2] > input[3] {
        input.swap(2, 3);
    }
    if input[0] > input[2] {
        input.swap(0, 2);
    }
    if input[1] > input[3] {
        input.swap(1, 3);
    }
    if input[1] > input[2] {
        input.swap(1, 2);
    }
    input
}

type Grid = [u8; 16];

fn generate_all_grids() -> Vec<Grid> {
    fn dfs(g: &mut Grid, idx: usize, out: &mut Vec<Grid>) {
        if idx == 16 {
            out.push(*g);
            return;
        }
        let row = idx / 4;
        let col = idx % 4;
        let box_row = (row / 2) * 2;
        let box_col = (col / 2) * 2;
        for num in 1u8..=4 {
            let mut valid = true;
            for i in 0..4 {
                if g[row * 4 + i] == num || g[i * 4 + col] == num {
                    valid = false;
                    break;
                }
            }
            if !valid {
                continue;
            }
            'boxes: for r in 0..2 {
                for c in 0..2 {
                    if g[(box_row + r) * 4 + (box_col + c)] == num {
                        valid = false;
                        break 'boxes;
                    }
                }
            }
            if !valid {
                continue;
            }
            g[idx] = num;
            dfs(g, idx + 1, out);
            g[idx] = 0;
        }
    }
    let mut grids = Vec::with_capacity(288);
    let mut g = [0u8; 16];
    dfs(&mut g, 0, &mut grids);
    grids
}

fn hint_positions() -> Vec<[u8; 4]> {
    let mut positions = Vec::with_capacity(1820);
    for a in 0..13u8 {
        for b in (a + 1)..14 {
            for c in (b + 1)..15 {
                for d in (c + 1)..16 {
                    positions.push([a, b, c, d]);
                }
            }
        }
    }
    positions
}

fn clue_group(g: &Grid, pos: u8) -> u8 {
    ((g[pos as usize] - 1) << 4) | (pos & 0x0f)
}

fn build_base_patterns() -> SResult<Vec<Vec<[u8; 4]>>> {
    let grids = generate_all_grids();
    let positions = hint_positions();
    let mut patterns: Vec<Vec<[u8; 4]>> = vec![Vec::new(); grids.len()];
    for ps in positions {
        let mut counts: HashMap<u32, u16> = HashMap::with_capacity(grids.len());
        let mut keys = Vec::with_capacity(grids.len());
        let mut groups_by_grid = Vec::with_capacity(grids.len());
        for g in &grids {
            let groups = sort4([
                clue_group(g, ps[0]),
                clue_group(g, ps[1]),
                clue_group(g, ps[2]),
                clue_group(g, ps[3]),
            ]);
            let key = pack_key(groups);
            keys.push(key);
            groups_by_grid.push(groups);
            *counts.entry(key).or_insert(0) += 1;
        }
        for (gi, key) in keys.into_iter().enumerate() {
            if counts.get(&key).copied() == Some(1) {
                patterns[gi].push(groups_by_grid[gi]);
            }
        }
    }
    for (gi, list) in patterns.iter().enumerate() {
        if list.is_empty() {
            return Err(format!("grid {gi} has no uniquely decodable clue set"));
        }
    }
    Ok(patterns)
}

fn base_patterns() -> SResult<&'static Vec<Vec<[u8; 4]>>> {
    static BASE: LazyLock<std::result::Result<Vec<Vec<[u8; 4]>>, String>> =
        LazyLock::new(build_base_patterns);
    match &*BASE {
        Ok(v) => Ok(v),
        Err(e) => Err(e.clone()),
    }
}

fn build_table(password: &str, layout: ByteLayout) -> SResult<Table> {
    let patterns = base_patterns()?;
    if patterns.len() < 256 {
        return Err(format!("not enough sudoku grids: {}", patterns.len()));
    }
    let mut order: Vec<usize> = (0..patterns.len()).collect();
    let hash = Sha256::digest(password.as_bytes());
    let seed = i64::from_be_bytes(hash[..8].try_into().expect("sha256 length"));
    let mut rng = GoRand::new(seed);
    rng.shuffle(&mut order);

    let mut encode: Vec<Vec<[u8; 4]>> = vec![Vec::new(); 256];
    let mut decode: HashMap<u32, u8> = HashMap::with_capacity(1 << 16);
    for b in 0..256usize {
        let pat_list = &patterns[order[b]];
        if pat_list.is_empty() {
            return Err(format!("grid {} has no valid clue set", order[b]));
        }
        let mut enc = Vec::with_capacity(pat_list.len());
        for groups in pat_list {
            let hints = [
                layout.encode_hint(groups[0]),
                layout.encode_hint(groups[1]),
                layout.encode_hint(groups[2]),
                layout.encode_hint(groups[3]),
            ];
            let sorted = sort4(hints);
            let key = pack_key(sorted);
            if let Some(old) = decode.get(&key)
                && *old != b as u8
            {
                return Err(format!("decode key collision for byte {b} and {old}"));
            }
            decode.insert(key, b as u8);
            enc.push(hints);
        }
        encode[b] = enc;
    }
    Ok(Table {
        encode,
        decode,
        layout,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SudokuSettings {
    password: String,
    ascii: String,
    custom_table: String,
    custom_tables: Vec<String>,
    padding_min: u32,
    padding_max: u32,
}

fn parse_config(settings: &Value) -> SResult<SudokuSettings> {
    let empty = Value::Object(Default::default());
    let settings = if settings.is_null() { &empty } else { settings };
    if !settings.is_object() {
        return Err("invalid finalmask sudoku settings".into());
    }
    let s = |key: &str| -> SResult<String> {
        match settings.get(key) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(format!("invalid sudoku {key}")),
        }
    };
    let u = |key: &str| -> SResult<u32> {
        match settings.get(key) {
            None | Some(Value::Null) => Ok(0),
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| format!("invalid sudoku {key}")),
            Some(_) => Err(format!("invalid sudoku {key}")),
        }
    };
    let str_list = |key: &str| -> SResult<Vec<String>> {
        match settings.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("invalid sudoku {key}"))
                })
                .collect(),
            Some(_) => Err(format!("invalid sudoku {key}")),
        }
    };
    let mut custom_table = s("customTable")?;
    if custom_table.is_empty() {
        custom_table = s("custom_table")?;
    }
    let mut custom_tables = str_list("customTables")?;
    if custom_tables.is_empty() {
        custom_tables = str_list("custom_tables")?;
    }
    let mut padding_min = u("paddingMin")?;
    if padding_min == 0 {
        padding_min = u("padding_min")?;
    }
    let mut padding_max = u("paddingMax")?;
    if padding_max == 0 {
        padding_max = u("padding_max")?;
    }
    Ok(SudokuSettings {
        password: s("password")?,
        ascii: s("ascii")?,
        custom_table,
        custom_tables,
        padding_min,
        padding_max,
    })
}

fn normalized_custom_patterns(cfg: &SudokuSettings, mode: &str) -> SResult<Vec<String>> {
    if mode == "prefer_ascii" {
        return Ok(vec![String::new()]);
    }
    let raw = if cfg.custom_tables.is_empty() {
        vec![cfg.custom_table.clone()]
    } else {
        cfg.custom_tables.clone()
    };
    let mut patterns = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in raw {
        let mut pattern = raw.trim().to_owned();
        if !pattern.is_empty() {
            pattern = normalize_custom_table(&pattern)?;
        }
        if seen.insert(pattern.clone()) {
            patterns.push(pattern);
        }
    }
    if patterns.is_empty() {
        patterns.push(String::new());
    }
    Ok(patterns)
}

fn resolve_layout(mode: &str, custom_table: &str) -> SResult<ByteLayout> {
    if mode == "prefer_ascii" {
        return Ok(ascii_layout());
    }
    if !custom_table.is_empty() {
        return custom_layout(custom_table);
    }
    Ok(entropy_layout())
}

fn table_cache() -> &'static Mutex<HashMap<String, Arc<Vec<Table>>>> {
    static CACHE: LazyLock<Mutex<HashMap<String, Arc<Vec<Table>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    &CACHE
}

fn get_tables(cfg: &SudokuSettings) -> SResult<Arc<Vec<Table>>> {
    let mode = normalize_ascii(&cfg.ascii)?;
    let patterns = normalized_custom_patterns(cfg, &mode)?;
    let key = format!("{}\0{}\0{}", cfg.password, mode, patterns.join("\0"));
    if let Some(cached) = table_cache()
        .lock()
        .map_err(|_| "sudoku cache poisoned".to_string())?
        .get(&key)
        .cloned()
    {
        return Ok(cached);
    }
    let mut tables = Vec::with_capacity(patterns.len());
    for pattern in &patterns {
        let layout = resolve_layout(&mode, pattern)?;
        tables.push(build_table(&cfg.password, layout)?);
    }
    let tables = Arc::new(tables);
    table_cache()
        .lock()
        .map_err(|_| "sudoku cache poisoned".to_string())?
        .insert(key, Arc::clone(&tables));
    Ok(tables)
}

fn normalized_padding(cfg: &SudokuSettings) -> (i32, i32) {
    let mut p_min = cfg.padding_min.min(100) as i32;
    let mut p_max = cfg.padding_max.min(100) as i32;
    if p_max < p_min {
        p_max = p_min;
    }
    if p_min < 0 {
        p_min = 0;
    }
    (p_min, p_max)
}

fn pick_padding_chance(rng: &mut StdRng, p_min: i32, p_max: i32) -> i32 {
    let p_min = p_min.clamp(0, 100);
    let p_max = p_max.max(p_min).min(100);
    if p_max == p_min {
        p_min
    } else {
        p_min + rng.gen_range(0..=(p_max - p_min))
    }
}

struct Codec {
    tables: Arc<Vec<Table>>,
    rng: StdRng,
    padding_chance: i32,
    table_index: usize,
}

impl Codec {
    fn new(tables: Arc<Vec<Table>>, p_min: i32, p_max: i32) -> Self {
        let mut rng = StdRng::from_entropy();
        let padding_chance = pick_padding_chance(&mut rng, p_min, p_max);
        Self {
            tables,
            rng,
            padding_chance,
            table_index: 0,
        }
    }

    fn should_pad(&mut self) -> bool {
        if self.padding_chance <= 0 {
            return false;
        }
        if self.padding_chance >= 100 {
            return true;
        }
        self.rng.gen_range(0..100) < self.padding_chance
    }

    fn encode(&mut self, input: &[u8]) -> SResult<Vec<u8>> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let tables = Arc::clone(&self.tables);
        let mut out = Vec::with_capacity(input.len() * 6 + 8);
        for &b in input {
            if tables.is_empty() {
                return Err("sudoku table set missing".into());
            }
            let t_idx = self.table_index % tables.len();
            let pool = &tables[t_idx].layout.padding_pool;
            if self.should_pad() {
                let idx = self.rng.gen_range(0..pool.len());
                out.push(pool[idx]);
            }
            let enc = &tables[t_idx].encode[b as usize];
            if enc.is_empty() {
                return Err(format!("sudoku encode table missing for byte {b}"));
            }
            let hints = enc[self.rng.gen_range(0..enc.len())];
            let perm = PERM4[self.rng.gen_range(0..PERM4.len())];
            for idx in perm {
                if self.should_pad() {
                    let p = self.rng.gen_range(0..pool.len());
                    out.push(pool[p]);
                }
                out.push(hints[idx as usize]);
            }
            self.table_index += 1;
        }
        if self.should_pad() {
            let t_idx = self.table_index % tables.len();
            let pool = &tables[t_idx].layout.padding_pool;
            let idx = self.rng.gen_range(0..pool.len());
            out.push(pool[idx]);
        }
        Ok(out)
    }
}

struct PureDecoder {
    tables: Arc<Vec<Table>>,
    table_index: usize,
    hint_buf: Vec<u8>,
}

impl PureDecoder {
    fn new(tables: Arc<Vec<Table>>) -> Self {
        Self {
            tables,
            table_index: 0,
            hint_buf: Vec::with_capacity(4),
        }
    }

    fn decode_chunk(&mut self, input: &[u8], pending: &mut Vec<u8>) -> SResult<()> {
        if self.tables.is_empty() {
            return Err("sudoku table set missing".into());
        }
        for &b in input {
            let t = &self.tables[self.table_index % self.tables.len()];
            if !t.layout.is_hint(b) {
                continue;
            }
            self.hint_buf.push(b);
            if self.hint_buf.len() < 4 {
                continue;
            }
            let key = pack_key(sort4([
                self.hint_buf[0],
                self.hint_buf[1],
                self.hint_buf[2],
                self.hint_buf[3],
            ]));
            let Some(decoded) = t.decode.get(&key).copied() else {
                self.hint_buf.clear();
                return Err("invalid sudoku hint tuple".into());
            };
            pending.push(decoded);
            self.hint_buf.clear();
            self.table_index += 1;
        }
        Ok(())
    }

    fn reset(&mut self) {}
}

fn tables_to_layouts(tables: &[Table]) -> Vec<ByteLayout> {
    if tables.is_empty() {
        vec![entropy_layout()]
    } else {
        tables.iter().map(|t| t.layout.clone()).collect()
    }
}

struct PackedDecoder {
    layouts: Vec<ByteLayout>,
    group_index: usize,
    bit_buf: u64,
    bit_count: i32,
}

impl PackedDecoder {
    fn new(layouts: Vec<ByteLayout>) -> Self {
        Self {
            layouts,
            group_index: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn decode_chunk(&mut self, input: &[u8], pending: &mut Vec<u8>) -> SResult<()> {
        if self.layouts.is_empty() {
            return Err("sudoku layout set missing".into());
        }
        for &b in input {
            let layout = &self.layouts[self.group_index % self.layouts.len()];
            if !layout.is_hint(b) {
                if b == layout.pad_marker {
                    self.bit_buf = 0;
                    self.bit_count = 0;
                }
                continue;
            }
            let Some(group) = layout.decode_group(b) else {
                return Err(format!("invalid packed sudoku byte: {b}"));
            };
            self.group_index += 1;
            self.bit_buf = (self.bit_buf << 6) | u64::from(group);
            self.bit_count += 6;
            while self.bit_count >= 8 {
                self.bit_count -= 8;
                pending.push((self.bit_buf >> self.bit_count) as u8);
                if self.bit_count > 0 {
                    self.bit_buf &= (1u64 << self.bit_count) - 1;
                } else {
                    self.bit_buf = 0;
                }
            }
        }
        Ok(())
    }

    fn reset(&mut self) {
        self.bit_buf = 0;
        self.bit_count = 0;
    }
}

struct PackedEncoder {
    layouts: Vec<ByteLayout>,
    codec: Codec,
    group_index: usize,
}

impl PackedEncoder {
    fn new(tables: &Arc<Vec<Table>>, p_min: i32, p_max: i32) -> Self {
        let layouts = tables_to_layouts(tables);
        Self {
            layouts,
            codec: Codec::new(Arc::new(Vec::new()), p_min, p_max),
            group_index: 0,
        }
    }

    fn maybe_pad(&mut self, out: &mut Vec<u8>, layout: &ByteLayout) {
        if !self.codec.should_pad() {
            return;
        }
        if layout.padding_pool.len() == 1 {
            out.push(layout.padding_pool[0]);
            return;
        }
        loop {
            let idx = self.codec.rng.gen_range(0..layout.padding_pool.len());
            let b = layout.padding_pool[idx];
            if b != layout.pad_marker {
                out.push(b);
                return;
            }
        }
    }

    fn encode(&mut self, p: &[u8]) -> SResult<Vec<u8>> {
        let mut out = Vec::with_capacity(p.len() * 2 + 8);
        let mut bit_buf: u64 = 0;
        let mut bit_count: u8 = 0;
        for &b in p {
            bit_buf = (bit_buf << 8) | u64::from(b);
            bit_count += 8;
            while bit_count >= 6 {
                bit_count -= 6;
                let layout = self.layouts[self.group_index % self.layouts.len()].clone();
                let group = (bit_buf >> bit_count) as u8;
                self.maybe_pad(&mut out, &layout);
                out.push(layout.encode_group(group & 0x3f));
                self.group_index += 1;
                if bit_count > 0 {
                    bit_buf &= (1u64 << bit_count) - 1;
                } else {
                    bit_buf = 0;
                }
            }
        }
        if bit_count > 0 {
            let layout = self.layouts[self.group_index % self.layouts.len()].clone();
            let group = (bit_buf << (6 - bit_count)) as u8;
            self.maybe_pad(&mut out, &layout);
            out.push(layout.encode_group(group & 0x3f));
            self.group_index += 1;
            let next = &self.layouts[self.group_index % self.layouts.len()];
            out.push(next.pad_marker);
        }
        let layout = self.layouts[self.group_index % self.layouts.len()].clone();
        self.maybe_pad(&mut out, &layout);
        Ok(out)
    }
}

enum Decoder {
    Pure(PureDecoder),
    Packed(PackedDecoder),
}

impl Decoder {
    fn decode_chunk(&mut self, input: &[u8], pending: &mut Vec<u8>) -> SResult<()> {
        match self {
            Decoder::Pure(d) => d.decode_chunk(input, pending),
            Decoder::Packed(d) => d.decode_chunk(input, pending),
        }
    }

    fn reset(&mut self) {
        match self {
            Decoder::Pure(d) => d.reset(),
            Decoder::Packed(d) => d.reset(),
        }
    }
}

enum Encoder {
    Pure(Codec),
    Packed(PackedEncoder),
}

impl Encoder {
    fn encode(&mut self, input: &[u8]) -> SResult<Vec<u8>> {
        match self {
            Encoder::Pure(e) => e.encode(input),
            Encoder::Packed(e) => e.encode(input),
        }
    }
}

struct SudokuStream {
    inner: BoxedStream,
    decoder: Decoder,
    encoder: Encoder,
    pending: Vec<u8>,
    write_state: Option<(Vec<u8>, usize, usize)>,
}

impl SudokuStream {
    fn new(inner: BoxedStream, decoder: Decoder, encoder: Encoder) -> Self {
        Self {
            inner,
            decoder,
            encoder,
            pending: Vec::with_capacity(4096),
            write_state: None,
        }
    }
}

impl AsyncStream for SudokuStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.inner.original_dst()
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        None
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.inner.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }
}

impl AsyncRead for SudokuStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending.is_empty() {
            let n = buf.remaining().min(self.pending.len());
            buf.put_slice(&self.pending[..n]);
            self.pending.drain(..n);
            return Poll::Ready(Ok(()));
        }
        let mut raw = [0u8; 32 * 1024];
        loop {
            let mut read_buf = ReadBuf::new(&mut raw);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        self.decoder.reset();
                        if self.pending.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        break;
                    }
                    let mut pending = std::mem::take(&mut self.pending);
                    let result = self.decoder.decode_chunk(&raw[..n], &mut pending);
                    self.pending = pending;
                    if let Err(e) = result {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                    }
                    if !self.pending.is_empty() {
                        break;
                    }
                }
            }
        }
        let n = buf.remaining().min(self.pending.len());
        buf.put_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SudokuStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_state.is_none() {
            let encoded = match self.encoder.encode(buf) {
                Ok(v) => v,
                Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
            };
            self.write_state = Some((encoded, 0, buf.len()));
        }
        loop {
            let (offset, len) = {
                let (data, offset, _) = self.write_state.as_ref().expect("write state");
                (*offset, data.len())
            };
            if offset >= len {
                let (_, _, accept) = self.write_state.take().expect("write state");
                return Poll::Ready(Ok(accept));
            }
            let mut chunk = [0u8; 32 * 1024];
            let chunk_len;
            {
                let (data, offset, _) = self.write_state.as_ref().expect("write state");
                chunk_len = (data.len() - *offset).min(chunk.len());
                chunk[..chunk_len].copy_from_slice(&data[*offset..*offset + chunk_len]);
            }
            let write_result = Pin::new(&mut self.inner).poll_write(cx, &chunk[..chunk_len]);
            match write_result {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.write_state = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    self.write_state = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sudoku mask write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    if let Some((_, offset, _)) = self.write_state.as_mut() {
                        *offset += n;
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn Validate(settings: &Value) -> Result<()> {
    let cfg = parse_config(settings).map_err(XrayError::Config)?;
    get_tables(&cfg).map_err(XrayError::Config)?;
    Ok(())
}

pub fn WrapClient(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let cfg = parse_config(settings).map_err(XrayError::Config)?;
    let tables = get_tables(&cfg).map_err(XrayError::Config)?;
    let (p_min, p_max) = normalized_padding(&cfg);
    let layouts = tables_to_layouts(&tables);
    let decoder = Decoder::Packed(PackedDecoder::new(layouts));
    let encoder = Encoder::Pure(Codec::new(tables, p_min, p_max));
    Ok(Box::new(SudokuStream::new(stream, decoder, encoder)))
}

pub fn WrapServer(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let cfg = parse_config(settings).map_err(XrayError::Config)?;
    let tables = get_tables(&cfg).map_err(XrayError::Config)?;
    let (p_min, p_max) = normalized_padding(&cfg);
    let decoder = Decoder::Pure(PureDecoder::new(Arc::clone(&tables)));
    let encoder = Encoder::Packed(PackedEncoder::new(&tables, p_min, p_max));
    Ok(Box::new(SudokuStream::new(stream, decoder, encoder)))
}

struct SudokuUdpConn {
    inner: Box<dyn PacketConn>,
    tables: Arc<Vec<Table>>,
    padding_min: i32,
    padding_max: i32,
}

#[async_trait::async_trait]
impl PacketConn for SudokuUdpConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let mut pkt = self.inner.read_packet().await?;
            let mut decoder = PureDecoder::new(Arc::clone(&self.tables));
            let mut decoded = Vec::new();
            let result = decoder.decode_chunk(&pkt.payload, &mut decoded);
            if result.is_err() || !decoder.hint_buf.is_empty() {
                continue;
            }
            pkt.payload = bytes::Bytes::from(decoded);
            return Ok(pkt);
        }
    }

    async fn write_packet(&mut self, mut pkt: UdpPacket) -> Result<()> {
        let mut codec = Codec::new(Arc::clone(&self.tables), self.padding_min, self.padding_max);
        match codec.encode(&pkt.payload) {
            Ok(encoded) => {
                pkt.payload = bytes::Bytes::from(encoded);
                self.inner.write_packet(pkt).await
            }
            Err(_) => Ok(()),
        }
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

fn wrap_udp(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    let cfg = parse_config(settings).map_err(XrayError::Config)?;
    let tables = get_tables(&cfg).map_err(XrayError::Config)?;
    let (padding_min, padding_max) = normalized_padding(&cfg);
    Ok(Box::new(SudokuUdpConn {
        inner: conn,
        tables,
        padding_min,
        padding_max,
    }))
}

pub(crate) fn WrapUdpClient(
    conn: Box<dyn PacketConn>,
    settings: &Value,
) -> Result<Box<dyn PacketConn>> {
    wrap_udp(conn, settings)
}

pub(crate) fn WrapUdpServer(
    conn: Box<dyn PacketConn>,
    settings: &Value,
) -> Result<Box<dyn PacketConn>> {
    wrap_udp(conn, settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn roundtrip_tables(cfg: &SudokuSettings) {
        let tables = get_tables(cfg).unwrap();
        let (p_min, p_max) = normalized_padding(cfg);
        let payload: Vec<u8> = (0..=255u8).collect();

        // Pure codec roundtrip.
        let mut codec = Codec::new(Arc::clone(&tables), p_min, p_max);
        let wire = codec.encode(&payload).unwrap();
        let mut dec = PureDecoder::new(Arc::clone(&tables));
        let mut out = Vec::new();
        dec.decode_chunk(&wire, &mut out).unwrap();
        assert!(dec.hint_buf.is_empty());
        assert_eq!(out, payload);

        // Packed codec roundtrip.
        let mut encoder = PackedEncoder::new(&tables, p_min, p_max);
        let wire = encoder.encode(&payload).unwrap();
        let mut dec = PackedDecoder::new(tables_to_layouts(&tables));
        let mut out = Vec::new();
        dec.decode_chunk(&wire, &mut out).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn roundtrips_ascii_entropy_and_custom_tables() {
        for cfg in [
            SudokuSettings {
                password: "sudoku-test".into(),
                ascii: "prefer_ascii".into(),
                ..Default::default()
            },
            SudokuSettings {
                password: "sudoku-test".into(),
                ascii: "prefer_entropy".into(),
                ..Default::default()
            },
            SudokuSettings {
                password: "sudoku-test".into(),
                custom_tables: vec!["xxppvvvv".into(), "ppxxvvvv".into()],
                ..Default::default()
            },
            SudokuSettings {
                password: "sudoku-test".into(),
                padding_min: 50,
                padding_max: 100,
                ..Default::default()
            },
        ] {
            roundtrip_tables(&cfg);
        }
    }

    #[test]
    fn validates_settings_and_custom_tables() {
        Validate(&json!({"password": "p"})).unwrap();
        Validate(&json!({"password": "p", "ascii": "ascii"})).unwrap();
        Validate(&json!({"password": "p", "customTable": "xxppvvvv"})).unwrap();
        assert!(Validate(&json!({"password": "p", "ascii": "bogus"})).is_err());
        assert!(Validate(&json!({"password": "p", "customTable": "xxx"})).is_err());
        assert!(Validate(&json!({"password": "p", "customTable": "xxpppppp"})).is_err());
        let cfg = parse_config(&json!({
            "password": "x",
            "custom_table": "xxppvvvv",
            "padding_min": 5,
            "padding_max": 10
        }))
        .unwrap();
        assert_eq!(cfg.custom_table, "xxppvvvv");
        assert_eq!(cfg.padding_min, 5);
    }

    #[test]
    fn go_rand_shuffle_matches_reference() {
        // Reference values produced by Go 1.27 math/rand.Shuffle.
        let mut rng = GoRand::new(12345);
        let mut order: Vec<u8> = (0u8..8).collect();
        rng.shuffle(&mut order);
        assert_eq!(order, vec![3, 5, 2, 0, 1, 7, 4, 6]);
        let mut rng = GoRand::new(1);
        let mut order: Vec<u16> = (0u16..16).collect();
        rng.shuffle(&mut order);
        let mut rng2 = GoRand::new(1);
        let mut order2: Vec<u16> = (0u16..16).collect();
        rng2.shuffle(&mut order2);
        assert_eq!(order, order2);

        // 288-grid table order for password "sudoku-test" in Go 1.27.
        let hash = Sha256::digest(b"sudoku-test");
        let seed = i64::from_be_bytes(hash[..8].try_into().unwrap());
        let mut rng = GoRand::new(seed);
        let mut order: Vec<u16> = (0u16..288).collect();
        rng.shuffle(&mut order);
        assert_eq!(
            &order[..16],
            &[
                271, 152, 276, 280, 85, 240, 213, 283, 250, 221, 92, 242, 91, 144, 103, 215
            ]
        );
        let mut bytes = Vec::with_capacity(288 * 2);
        for v in &order {
            bytes.extend_from_slice(&v.to_be_bytes());
        }
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "7ae7cdd106b09703925ff6e62bab4e33592f74794a890fa21bb037423e67efde"
        );
    }

    #[tokio::test]
    async fn udp_roundtrip_drops_bad_datagrams() {
        use xray_common::{Address, Destination, Network, PacketPipe};
        let settings = json!({"password": "udp-test", "ascii": "entropy"});
        let (client_pipe, server_pipe) = PacketPipe::pair(16);
        let mut client = WrapUdpClient(Box::new(client_pipe), &settings).unwrap();
        let mut server = WrapUdpServer(Box::new(server_pipe), &settings).unwrap();
        let dst = Destination {
            Network: Network::UDP,
            Address: Address::IPv4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            Port: 5353,
        };
        let pkt = UdpPacket {
            payload: bytes::Bytes::from_static(b"hello udp sudoku"),
            source: None,
            destination: dst.clone(),
        };
        client.write_packet(pkt).await.unwrap();
        let got = server.read_packet().await.unwrap();
        assert_eq!(&got.payload[..], b"hello udp sudoku");
        assert_eq!(got.destination, dst);
        let reply = UdpPacket {
            payload: bytes::Bytes::from_static(b"reply"),
            source: None,
            destination: dst,
        };
        server.write_packet(reply).await.unwrap();
        let got = client.read_packet().await.unwrap();
        assert_eq!(&got.payload[..], b"reply");
    }

    #[tokio::test]
    async fn streams_roundtrip_in_both_directions() {
        let settings = json!({"password": "stream-test", "ascii": "ascii", "paddingMin": 10, "paddingMax": 30});
        let (a, b) = tokio::io::duplex(4096);
        let mut client = WrapClient(Box::new(a), &settings).unwrap();
        let mut server = WrapServer(Box::new(b), &settings).unwrap();
        let client_payload: Vec<u8> = (0..300u32).map(|i| (i * 7) as u8).collect();
        let server_payload: Vec<u8> = (0..400u32).map(|i| (i * 13) as u8).collect();
        let c2 = client_payload.clone();
        let s2 = server_payload.clone();
        let server_task = tokio::spawn(async move {
            let mut got = vec![0u8; c2.len()];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, c2);
            server.write_all(&s2).await.unwrap();
            server.flush().await.unwrap();
        });
        client.write_all(&client_payload).await.unwrap();
        client.flush().await.unwrap();
        let mut got = vec![0u8; server_payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, server_payload);
        server_task.await.unwrap();
    }
}
