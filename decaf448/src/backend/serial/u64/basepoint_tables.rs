//! Precomputed multiples of the generator, for the 64-bit serial backend.
//!
//! **This file is generated.**  `tools/gen_tables.py` writes it, and
//! `tools/gen_tables.py --check` fails if it has been changed by hand or
//! has fallen behind the script.  To change anything here, change the
//! script and run it again.
//!
//! The file holds two tables of multiples of the generator B of decaf448,
//! as the point `TWISTED_BASEPOINT_POINT` of the twisted curve:
//!
//! * `DECAF_BASEPOINT_TABLE_INNER`, the radix-16 table that fixed-base
//!   multiplication reads: 56 parts of eight points, where part i holds
//!   256^i·B, 2·256^i·B, …, 8·256^i·B;
//! * `AFFINE_ODD_MULTIPLES_OF_BASEPOINT`, the 64 odd multiples B, 3B, …,
//!   127B that the variable-time computation of a·A + b·B reads.
//!
//! The points are in affine cached form (y+x, y−x, 2d̂xy), and every
//! coordinate is fully reduced: eight limbs of 56 bits, least significant
//! first.  The tables take 86 016 and 12 288 bytes.
//!
//! The script computes the points with the Python reference model and
//! checks each of them against an independent scalar multiplication.  The
//! tests of `crate::constants` check in turn that the constants are what
//! the run-time constructors of the crate build from the generator.

use crate::backend::serial::curve_models::AffineNielsPoint;
use crate::backend::serial::u64::field::FieldElement56;
use crate::decaf::DecafBasepointTable;
use crate::edwards::EdwardsBasepointTable;
use crate::window::{LookupTable, NafLookupTable8};

/// The table of the multiples of the generator behind
/// [`DECAF_BASEPOINT_TABLE`](crate::constants::DECAF_BASEPOINT_TABLE).
///
/// Part i holds j·256^i·B for j = 1, …, 8.
#[rustfmt::skip]
pub(crate) static DECAF_BASEPOINT_TABLE_INNER: DecafBasepointTable =
    DecafBasepointTable(EdwardsBasepointTable([
        LookupTable([
            // 1·256^0·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006079b4dfdd4a65, 0x000c1e3ab470a1c8, 0x0044d73f48e5199b, 0x00d0452714141818,
                    0x004c74c393d5242b, 0x0024080526437050, 0x00d48d06c13078ca, 0x000508de14f04286,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006079b4dfdd4a64, 0x000c1e3ab470a1c8, 0x0044d73f48e5199b, 0x00d0452714141818,
                    0x004c74c393d5242d, 0x0024080526437050, 0x00d48d06c13078ca, 0x000508de14f04286,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00df1c4564ea331a, 0x0061d62834161d17, 0x003ecf13b4796719, 0x00da5ff1da720e7c,
                    0x00c217b6d342cfe6, 0x00ae3e60d92d1368, 0x00eaafcdf0965bf0, 0x0055ffa716590db7,
                ]),
            },
            // 2·256^0·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b1deddd748890d, 0x005e0419dc0126a3, 0x0057c85644a0006f, 0x00e0586b2942b982,
                    0x00be90ffe71bd87d, 0x0097d2b66a37a06c, 0x00a425a8c7e85856, 0x00d32eeb1556504e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00481880173e63f8, 0x00d4b188dfe3f3c1, 0x00620fb9576431cb, 0x004b9631bea116e0,
                    0x00ccbc3a21a2159f, 0x00e4578ad0a93326, 0x008bbea9a0820eb2, 0x00e95b306fb34e38,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004cccedba886412, 0x008f5bbc56413d08, 0x0006ab49f30e9ee3, 0x009fed353e58d36d,
                    0x00d866eb61b36077, 0x00d2bf0e646f3f60, 0x00b9dff1dd1a896d, 0x0015e450ec97aaa9,
                ]),
            },
            // 3·256^0·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0018762033a8e9d1, 0x00c32a67c92a4508, 0x0099302174f92415, 0x00e207a4f0b28b59,
                    0x007f4ad2d98d366a, 0x0051a7aa3d395073, 0x00ac47968b2b0d73, 0x00d5cf9c39aa5d3c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009d41f91a5d116b, 0x00042c25ad3e30c5, 0x00e9850767ccea45, 0x00b432b740b50eda,
                    0x0019bbfcaaffdd49, 0x00008d8f2b798bca, 0x00a812d3e9adc233, 0x00a4ff2dad6287aa,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000b42f0ea3bafb0, 0x0059870898d3885e, 0x00597fcbdfc20a72, 0x003841e868634cb5,
                    0x00086bb2c6e94f67, 0x003dcaeacd0ef7a7, 0x0088d22e4bda8eaf, 0x003d0f765fc58d64,
                ]),
            },
            // 4·256^0·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004640cd24f5486c, 0x0075c37d65f5cb50, 0x00247a55c86acefd, 0x0076c40819fbe7bb,
                    0x00f760f10d11ebe4, 0x00472b52c65cfad7, 0x00f81935366fbdfa, 0x006748a9bc61a84c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008f1cd1191a0316, 0x009cfd18f8d19254, 0x00ae252155fde116, 0x00ddb87c99c5381b,
                    0x00ef782a6547b941, 0x0001076b162f5939, 0x009ba44fbd22151e, 0x00ffbdea36c5ac34,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bb6508725d44b1, 0x000ef5e475c453b6, 0x00a1a27468e9cda2, 0x008ce08e1c7a2672,
                    0x00d54dc1e0993445, 0x00ed1da174e2fd8f, 0x00ef1f2da43a0c9e, 0x0045a636c2d555e9,
                ]),
            },
            // 5·256^0·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007df075e2c965e5, 0x0012934b40a4ba1a, 0x00e893030d9580a2, 0x00cef5813de24da5,
                    0x00e75c1659252dd4, 0x00382c7ed245c7da, 0x00c528c2b26437d4, 0x009f6f3645321672,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0019db89bd7ef409, 0x005ff48a0008e158, 0x005d3f2cf040322a, 0x002fb4241189fce4,
                    0x00faab198facad97, 0x006f504e50f9e512, 0x002848e5a6883032, 0x003843e2cd9f1ba2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006002863953cca9, 0x005afcbd57993475, 0x00a5d022985ece8e, 0x00f3589f2890ff24,
                    0x007ffb2336bae939, 0x004c3f255a2bcc41, 0x00e3072f6f52f12a, 0x0082887cdd778188,
                ]),
            },
            // 6·256^0·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f4ed5914250242, 0x004da99e182b936e, 0x009f7fc7555cba2c, 0x00a42b2e2ee042a6,
                    0x000396f19c94814d, 0x008340337dc65c1f, 0x00150b1b051e2e87, 0x00e2aedd5837bfe5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00fef8dfe2c86277, 0x002587d895650f9f, 0x00e795d497da51f9, 0x0074d59f9db65911,
                    0x00b48cca164e3330, 0x005621fc347f5ec5, 0x0060f2538088ccd4, 0x00c0db712ec8c80b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00fdf77fbea6a254, 0x0044229de430d86b, 0x000d46814154ab70, 0x0028e3db4cf3b031,
                    0x00089ab4e86b41de, 0x00a4e68a6beef698, 0x0036b7dcb625438f, 0x003eb2f8e7db8b5d,
                ]),
            },
            // 7·256^0·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007ebf3afd88eef7, 0x00565ce679233928, 0x00376d806a48b5cb, 0x00464b4935106c60,
                    0x0067d353d479d460, 0x00c88543d541d088, 0x006422dab61ce371, 0x0082d57dadac808f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d59b2183c14092, 0x0012ef26b6293f7d, 0x00099737423927b9, 0x003f7ab668e1089a,
                    0x0097831937f8459f, 0x00aecf35323073e6, 0x00de2b6edf68125c, 0x00e94a2e7444a083,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008ac16bda0a22cb, 0x00328b5b8baca129, 0x00c4430cae21f220, 0x009825793d3719d7,
                    0x009f552a31229c6c, 0x002e8edb13a85eda, 0x0071ec6f91f43916, 0x00118fa4f210c971,
                ]),
            },
            // 8·256^0·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00689f0619dcc201, 0x00187c515c103fee, 0x0010f927acb8f602, 0x004d5b5a15b9dbc7,
                    0x00ead4362806be17, 0x00fdb02d9b3b7e4e, 0x009b1b445c4765b2, 0x005660ad430f855f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00518b1202c01ab8, 0x002bec9fb0f2fcef, 0x00e687a6997eec94, 0x007b6721f0a71c41,
                    0x0060b95c89f45c98, 0x00a837a64ddd347e, 0x0003a8d327e26ccc, 0x00d1c6dd86720ee9,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00179c8cf4469cff, 0x0073190b924af056, 0x008d0ca1cbea098a, 0x0056c9ba6e5ce710,
                    0x00476ca9c6b879bb, 0x00c4a5df9761b34d, 0x006206ec7b3f9db3, 0x00da32e589bc1eb7,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^1·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00946b18a226a639, 0x0042e369efd52bc6, 0x00197677c5808fc5, 0x005cf82899a44655,
                    0x00af45bf7f30b730, 0x00f557a62ae61957, 0x00217e20fffe7431, 0x0071f3675b072cee,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005d2d42288ffd03, 0x00d79556ce83f0f5, 0x000a868d21a835e0, 0x007a08e579379a80,
                    0x007f8f01d7f4bb4d, 0x00ac544ab970300a, 0x001bc9aebe416d3e, 0x00a4b1b75b2b925a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005aeb1a84375705, 0x00d3f2ac8a63ba76, 0x00bd6f567c992e87, 0x0035f6346497f93d,
                    0x00a6d418f597cd51, 0x005222c3aefb7aaa, 0x001581595a58d817, 0x00d467f60d902d4b,
                ]),
            },
            // 2·256^1·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001527374a751a23, 0x0018608beeb605e8, 0x009ae369824bf5c0, 0x005f845aca5be076,
                    0x007ec1aeb3b3ccbd, 0x00b9b5a7b9e58fdd, 0x0090646450064227, 0x00163b0626b9d0af,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e1bf29a9db69ff, 0x001f351bedd718a8, 0x0098669cf41f171a, 0x00803bfb6f6c6ee1,
                    0x00e0db9766822331, 0x004460cc852312a2, 0x000f2fd8929b1ee5, 0x00f53fe3bf9ec364,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a770a5daca9f01, 0x006ffa0b78743671, 0x00de11a590b38a77, 0x0004bea2c560a1ab,
                    0x000ec2ff4044e863, 0x00815f14aa48e288, 0x004ae8c76b2da8ca, 0x00209fd32a69d9bf,
                ]),
            },
            // 3·256^1·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e678ba48fe2a2f, 0x0005e5f11b195fb8, 0x005c764cb2d525ba, 0x00ae4aa7f13dccae,
                    0x000487d94e73cbdd, 0x00a40c863784140b, 0x007d206e3c2af408, 0x00c911bbd2c7ccbd,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0057a15e3995735b, 0x00fe69d8b465ab47, 0x00002f0f1bbee007, 0x00e98b4131753891,
                    0x004b315cacc77cb8, 0x0079a7fdf9bef581, 0x00c7bcd5e44893a8, 0x00436b47a8121f7e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0032e3362d7cb3bd, 0x00cdcb4280734032, 0x007da490ac7fd82e, 0x008453166aa54693,
                    0x001c41c658860071, 0x000ef9aa01f68d6b, 0x00c6b8407af5880e, 0x0003b68e1fb80f2e,
                ]),
            },
            // 4·256^1·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00720fe410dd2dc4, 0x00e926878ff0fec5, 0x00e61f0bc9b1cccf, 0x0016bbe94c27d5b4,
                    0x001b02db5b5379b5, 0x00e9e12bff162357, 0x00b462bd64910696, 0x00e1dc3ea93cc0ac,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0004c2115d433cfb, 0x0096ff88c14a127d, 0x001ee81549fa97e6, 0x0031b2fab12b5112,
                    0x0019e84836d250a5, 0x001bb29b7d6edeb9, 0x0090564620093db9, 0x00c2c371884bb59d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002708fa72124f23, 0x00a8e07341a9c369, 0x005b2feda0b3602d, 0x00f0a07fb1fad36e,
                    0x0022d3761322d7a4, 0x00908d35788b60c5, 0x0014b496467b58e4, 0x0065f08850fe7f16,
                ]),
            },
            // 5·256^1·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00560fda3f9f9f23, 0x005b63da52a33938, 0x00ef7f07852e8ae7, 0x00865e496e93df47,
                    0x00a242a6bda63f7c, 0x00ed9d25c1e6a7de, 0x00acf7da08d9650d, 0x0093238a42965b6f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f8bbdcb9296516, 0x004531ae2a2d249c, 0x004c60b595ef15f6, 0x000c5439248ec559,
                    0x00436298d2f26f31, 0x001c37c84f9cc0b3, 0x0073258ce1f9edcd, 0x004a4c7190f382f0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008d26d37546219c, 0x0055a9ff0453782b, 0x0014e6f7d307ffc9, 0x00a47463be6de83b,
                    0x007107fdb0e09282, 0x004f69d9f8497580, 0x00c94a2ba3e04237, 0x004dd32ed4997a02,
                ]),
            },
            // 6·256^1·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d57fe024f9433a, 0x0088c2ab898e709c, 0x0023faec1e11323a, 0x005016e9bba80264,
                    0x00c609aa8270b54a, 0x0010e3d91ec1c5d1, 0x007ef0ee0462517e, 0x00ea768ba7405593,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00739fbfffea25db, 0x00a4501ef5301555, 0x006935b6bc31940f, 0x006ada202813e532,
                    0x00bcc618c78fe3f7, 0x00f30fc475d6519d, 0x00b373a49ab10afb, 0x00565821d6dd0daf,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bc722f802b6823, 0x0014ff880c908edc, 0x002c9650c490f2cd, 0x00c92042561cfe23,
                    0x0042bf6838615d92, 0x009219f720d2c8b0, 0x00dcc6dd65ff6def, 0x0003ea0d3d394178,
                ]),
            },
            // 7·256^1·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007457ce0f612bb8, 0x00d4b301095017f8, 0x009e6ebbfbf4fd7d, 0x003661222884d1b8,
                    0x00e5eab15ebf7c7e, 0x008693b6d780318b, 0x00524716a5465ffc, 0x008cde64b361f009,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e156be92d477b8, 0x00c1e8b314ce5e0f, 0x00476cd1680dbc59, 0x00767e052215d3c4,
                    0x0037145824bfe19e, 0x00f92ea9887ccaec, 0x00c589e2039232f1, 0x0066687afeb7a3fe,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d6a74f9e278a53, 0x007d08210e61709c, 0x00487bd9d1dce016, 0x0099ce5118edc278,
                    0x004e994bbadf2501, 0x001b2f3a37681c0f, 0x003e62d6f5f9c741, 0x00c66beeee8c3187,
                ]),
            },
            // 8·256^1·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006905b458b5323a, 0x00d03db11e9147b2, 0x00b1658944c30cd6, 0x0015bc0ec465c092,
                    0x0021b09cd42795d6, 0x00c7bb365537e8a4, 0x002f18f74702dece, 0x00896fcf20d18b1c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0014415dacb749a0, 0x0062cd5930651191, 0x00b895bc3ebbd2c0, 0x002227f9d28c1f1b,
                    0x00e84e18bc4d9d32, 0x00a01d7f00a1f15c, 0x00f4a5a9b2a487c0, 0x008b46f6033db963,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0073dd196fe354e0, 0x008be6a0b777970a, 0x00355a871a2faec5, 0x003ce78191a68055,
                    0x0016142a3b721848, 0x00130ef0d1d7c7a2, 0x000bcdcb814f6e74, 0x006d81fe75190c5e,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^2·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008a013174d4cdee, 0x004914f9fe944564, 0x00f37ee50a2917f0, 0x000f0be872955ec3,
                    0x00963c1673b69ef8, 0x008e6d785f43b2c6, 0x0009216d9da956d1, 0x00cf46b4cc9d6425,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00877f29c460235a, 0x0028c872c2e81d6c, 0x0080a1d1d759a12a, 0x00bc6111cd9df5c6,
                    0x0014bf405e0a66c8, 0x00c3475dfa51b309, 0x007324473cb6bd1a, 0x00de7e9263e61d06,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a46fcbbb3e52fa, 0x001633ee57de1c0c, 0x003de3e1a9df99d9, 0x00378ccc9b9b1203,
                    0x00e0411b987dc2df, 0x00b3114c7822764d, 0x00ece09847b6f91a, 0x001ecf69e700903b,
                ]),
            },
            // 2·256^2·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0038721702993e34, 0x00e2559cfab963ae, 0x00591479177ca981, 0x00b7292f17b9d2bc,
                    0x008d3db58c3f9cf0, 0x0005e60fc50d8fe2, 0x0005072dcae9c638, 0x001a0d436826d2f6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dba47a0b9fae85, 0x00fa105a55739969, 0x0062329ba29ddc81, 0x004030fb75841579,
                    0x00fb2d325881935a, 0x002aae7fb22f6804, 0x00c93c9fdda66e44, 0x00deead411052df8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000d0bf2b5c8efdb, 0x00ce76a2c5324c8f, 0x00048fbdd9a72b71, 0x0030a6e09fd2ca29,
                    0x00094e9c359d9fd4, 0x00f3437e3a93a67a, 0x00aadc46b66d52be, 0x007510c088daedfc,
                ]),
            },
            // 3·256^2·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0099537dfb8ec93e, 0x00c1a61fa4a5aa86, 0x001af8dfc8c3510e, 0x00923dad21084411,
                    0x00819dedb6b5ac61, 0x00bb6794b947270b, 0x00fe32ecb36f4d72, 0x005e9096509ba185,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008a869cac98fcb1, 0x000ca6555a102262, 0x00ce39b46bc1bfe2, 0x00433f520b65297c,
                    0x00787d233a77ccd5, 0x00b0cfb3ffbd7326, 0x00ad5c8902a58e35, 0x00b4a787372b9377,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009adebfcd60e448, 0x006df6a4bf0895df, 0x0002fa289a9473ae, 0x00d21e1d1d27a981,
                    0x00db103146edc669, 0x0056c96c9ce0f8cc, 0x0030f653a22a4d46, 0x009b06942229a684,
                ]),
            },
            // 4·256^2·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009dd02a45c53abe, 0x0050bae0c72687e5, 0x00f6fcc58e4697a0, 0x005f1e02e009d7fb,
                    0x00456bd4121af28e, 0x00f2a6be5abe6a9a, 0x0043bf1e5b98ffcf, 0x00c6cbcb315dd4cf,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0044607f9832de30, 0x00228dc077f9b4a6, 0x00a36320fe2574dc, 0x001c76887618a6eb,
                    0x0096e7c07a45601e, 0x00364eb1933ebb4f, 0x007fb3d9ce4b54e4, 0x00b077b6648b4ad9,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0011621b7b06467d, 0x003bf7bbb10abf5c, 0x00da9c9dcbfaf654, 0x006cea6ba99e9f42,
                    0x00cf482f402ca659, 0x00243b7c5a97570b, 0x00f3a1882253337a, 0x00cbb853f5eeecc9,
                ]),
            },
            // 5·256^2·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005e2e2376f4406f, 0x001c2809a2b2dd13, 0x002886edb498979a, 0x0075faed68a17216,
                    0x0072c06977948b5a, 0x00ea5387655ae619, 0x00a608407dd6ec22, 0x00aabad443f7ef7e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c25d7f9a0863f4, 0x00b86f9a0e861916, 0x0034456413c4645e, 0x0008948f6428d6e0,
                    0x00c50644e4e0a133, 0x00ab3a31e4ef2f20, 0x00bf63e2710a71e6, 0x007bdd977fed81ed,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a7b577b0d9dda3, 0x008a63485ba41e31, 0x00a52473d358c9e9, 0x00fe1383f994aad3,
                    0x006f22cf6cbbf48f, 0x00be16153599f1bd, 0x00a1a74c8d82e624, 0x00e78dfa586a12c8,
                ]),
            },
            // 6·256^2·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00925fe05b5b5882, 0x000741aacad2ef90, 0x00dc877697251006, 0x00fc0508936606d0,
                    0x0032a533661cf3f7, 0x00faf0ff712959f8, 0x00df564d5ca014bd, 0x008ad54169062af2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00fdf330077e37a3, 0x003cf5fe4a059e7e, 0x007c066f91a7c1f7, 0x00d5a381fa53c91a,
                    0x00d465ab28b87258, 0x007695686d79a551, 0x00355f3b53095362, 0x00b9c482853ac3ba,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00fae2c25f9f2a71, 0x00ffb8fe7ed5b591, 0x00a4306675e5f6f8, 0x009d4cb9c661b8c0,
                    0x007df337029a28c7, 0x00337e006fb1f2a9, 0x00751c3a19a7c6bc, 0x004e4d666a5332fd,
                ]),
            },
            // 7·256^2·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0071057f7a17d399, 0x001d9757d06534b1, 0x0087057507514e35, 0x00a29d3fc538b23c,
                    0x00c47a0bd1843023, 0x0023cb5fbe068ce6, 0x00726d453b854699, 0x00f270d00650057c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0062a44a14cef892, 0x00ed9ad5cfa4ef9f, 0x00a6cf93f9944c03, 0x008155a2ddf6284e,
                    0x00ed59a69a24cfc8, 0x00e3d93ab83e125d, 0x000794b93f5ba780, 0x00b4391d6a3e6f70,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00015f6001aec0d5, 0x00caba74ad38f047, 0x005ccd39f3edf82c, 0x0043f206533618ec,
                    0x003ed6231db8ef36, 0x0047716241e3a505, 0x007a63fc04d32f17, 0x0044b8471020ce66,
                ]),
            },
            // 8·256^2·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002c1f4a933aa406, 0x0092005a347b94a5, 0x0012325d40bb7384, 0x00cae2652c7a445b,
                    0x006bc0aa5772eade, 0x00f449b2d7131c5a, 0x000711339e5f207c, 0x0010f7279ff366c5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00296ca2b5694cff, 0x00c407eb3fcb2c29, 0x00071b686ade6cc5, 0x00e46de17bcf9013,
                    0x00c9342fc5aecba7, 0x007cd83c3d3ae8a1, 0x00ebaf9c954e0b11, 0x0008fd7b63860471,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a7c75675af0ce0, 0x00158a900388db73, 0x00ebcf1b8ef2e795, 0x001bbf1c4b069ee7,
                    0x00b1c0299c1d6f51, 0x00aed511392ee10c, 0x00919149780d7e05, 0x0026430b3e173513,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^3·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b03146400fdca0, 0x00c325e71abcb6e8, 0x008ff12ab2eb1d60, 0x00b43ee1386f6ea7,
                    0x0036ddd856f39f3e, 0x00b96bb2494821e5, 0x003de9128feeb919, 0x00164c9f805f20fd,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0063e4641c7602dc, 0x009de91497d46371, 0x00de7fc4c512581a, 0x0007d821f0774c58,
                    0x0079b3122ed009b7, 0x0008ffc9034df024, 0x005792a3b7513b35, 0x00e9a6007b1b7a2d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0036ea85d36afe55, 0x008f6ccd5cd3d19d, 0x00261d1392186698, 0x00d8c0e29c34aa37,
                    0x00e82e87a94abd01, 0x008782c100e520d8, 0x00d3a917f5a7523f, 0x001543fec58c377f,
                ]),
            },
            // 2·256^3·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00909bd09d039b74, 0x00e34248d0b4dc8d, 0x00684153775a7c04, 0x00acc5e530723d0b,
                    0x0001a53702eaf399, 0x00ad7db94740508d, 0x00515ec6f99d20ee, 0x00c7d837fb3698ce,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a56ebb721e5c8d, 0x00950365cbdf59dc, 0x001f554832009059, 0x0049096b21ac554d,
                    0x008d042410a1bc86, 0x00f1ee2b2d3fda22, 0x00826c80dc15f11d, 0x0037cc2817ff4fa7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008c837715c79eda, 0x00babb4f5ef4e4ad, 0x001228b3f3008a46, 0x00050f4ce82028ec,
                    0x00184594a5b8c03a, 0x001dbb43912ed185, 0x00aec5cfe45eebbb, 0x00ac86f9528ebffe,
                ]),
            },
            // 3·256^3·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00af8a0fc6d2e3af, 0x007a0c83a153a36e, 0x00d3ac2cad8c1d49, 0x003764800918330f,
                    0x00f24a76dc70d3c2, 0x0027febc74b77c81, 0x008a252029c0666c, 0x006ea554f47a41a8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0035b1c9235ce35f, 0x00e29d6e0e8418ff, 0x005133eab6e8876f, 0x00a58d22d3c2911a,
                    0x0051c376511e8655, 0x00ffa31b37011b31, 0x00cdfb0ed21cc3cf, 0x005d99b6e504a8b6,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00de617a54a6b735, 0x00259090aa1b561a, 0x001d47d6bfbf917b, 0x006820d88aced439,
                    0x00b6d32d90360b31, 0x0097b33ea6c19d50, 0x003a112b0ef64ec5, 0x00afb621841a7048,
                ]),
            },
            // 4·256^3·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00890c9bfa354ea6, 0x00167f1c428c9321, 0x004da5b5545bbfc7, 0x000feb588f604578,
                    0x00a37bc497861bac, 0x006b81a04285ecb3, 0x00228c10cc596df6, 0x00e53dfb2dd4f471,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0049e2ba70319f15, 0x00f6eb923c76fab8, 0x003a1a13154ebe8a, 0x00a22f790b9ca5b4,
                    0x001e7bcd96caf8f7, 0x000f6eaf5d428a55, 0x00ba685473b182eb, 0x005ae232aedcc370,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0072ec2e0137efb6, 0x00ff48fdedd0e56b, 0x00f3e3010843e759, 0x005384b8abe90c54,
                    0x006f7a0521d5b028, 0x00f4e4163cd12706, 0x00be8bd16835af9e, 0x000fb7290c04f842,
                ]),
            },
            // 5·256^3·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006e7e913941ea55, 0x00f83577b318aade, 0x00d790e9c428e0cc, 0x00f9dc624504266b,
                    0x004102217143e7f6, 0x0068d42330d19a42, 0x00ce5fdcac02ebfd, 0x00d97e91c2412938,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b8e7dfc1d8bdac, 0x0085e018f01f03a7, 0x00be7988e21d895d, 0x004f48d3a6dc1ca8,
                    0x0095c08b5d9656c0, 0x00cc450c3f4a30ce, 0x00944d98aab9270f, 0x003deeedc2672000,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c084a3ae8fd6ca, 0x0013e74790abf9a0, 0x006469ccd3be654f, 0x001ec029e3741f44,
                    0x0015c152b22d2ff1, 0x00f340bbe8136e1a, 0x005053067c053c3d, 0x006c1e1c08731fca,
                ]),
            },
            // 6·256^3·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0093b3fbb53616ee, 0x008b40062cc17938, 0x00746e413e13b0f0, 0x001edeb7237baa63,
                    0x00681948fdb5980d, 0x00dd184cb22136ed, 0x00fe85f5f84c648d, 0x0070611ac9ace4ac,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b348bf087da6d3, 0x00133e845ca07371, 0x004cfa4ee04d978b, 0x00131283bbbeb34c,
                    0x00e4a48b18812269, 0x00a5f9cb92a09f42, 0x002ec6be6a2c9d3e, 0x003d872e23fd0d60,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001038b6b56e7e8b, 0x004ee64718896070, 0x00865b9b4985e302, 0x00b39766b16fd1ed,
                    0x00f95b67f61c2047, 0x00298e1e25a29161, 0x00fbd2fa84465257, 0x009cf4343a3e2def,
                ]),
            },
            // 7·256^3·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0046c44487141ce0, 0x00561a280bf6c2df, 0x00da3e339b827ab6, 0x006cd71040021aea,
                    0x00e073bfc0929a00, 0x00c4c4bf19253798, 0x00fe4b537538a1d9, 0x00fd7883e5d74d9e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00372e4c84a81c0e, 0x005a4264e1743796, 0x0090673b5d9146c0, 0x00b2be5611a0ff5c,
                    0x0093f2f19d5dfdc1, 0x00193feb05153234, 0x00ceaa971c358c84, 0x00c9aa60b95653f5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ba4a7f06e22c26, 0x000262475289ea5b, 0x004f52a31ed6e560, 0x00e47cc511afaf14,
                    0x006edf05311924f1, 0x00ca0965f6fab19d, 0x00ac30ed18d1f599, 0x0021db41fe4faa3b,
                ]),
            },
            // 8·256^3·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002d9965704b232c, 0x0073bc52f5f7f1c6, 0x009dc7efe780003a, 0x00776888cb98bb62,
                    0x00b393edf674530c, 0x009494f27f4f336a, 0x0037f3838c747142, 0x00d2e4ce60d9e562,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0085fca199a64d6f, 0x005a2e3efdf87d3f, 0x002f048de66fe288, 0x00b7fffafc4c5e0d,
                    0x002b89f92570f0b5, 0x00b2489b09616fa1, 0x00355fc4651002b2, 0x00bb08d32e818fd0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001ef48082eb56ca, 0x006d7f428124f583, 0x0063b1e949130bb2, 0x001f7f08076137f1,
                    0x005c04ed4e27327d, 0x00bc60d8ecd64d93, 0x003d491cac78452c, 0x0076536a7c8cc5a7,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^4·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00db9bfde5ee7d85, 0x009bbe76a86262f0, 0x0011f98f6e063183, 0x009aaa7d8a9bb34f,
                    0x00289ef8821ec950, 0x00f1e02de51afd29, 0x00b814d1f0071ff3, 0x003ef70e94a916e7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0066e6a94794445e, 0x0064035def3c1847, 0x00f80d6848323df3, 0x00610b72b1601f82,
                    0x00eaf1356e41623c, 0x00e0b8528d71e3dd, 0x002a51a55aff1a18, 0x004d44c869b056c6,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003ae3b041da8dae, 0x003a64a783c43a68, 0x00395df944d4e02e, 0x00ebcfce1c06ed2b,
                    0x0006e299838c46b9, 0x00f9807426cbab5c, 0x00840a1415b33f35, 0x0039fe9dbd1b0e32,
                ]),
            },
            // 2·256^4·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a10f0e4a65e84d, 0x00bab9b9a1c43bb1, 0x00e2925b71a3b9ec, 0x0008d371859b980b,
                    0x00a31ee0c4ce961d, 0x000b4ec098f4ffd6, 0x00e2982eee905be0, 0x00562ba776e57e96,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008952cd3d447b1d, 0x00b65474a0c63b26, 0x00318df658fe5e86, 0x00dd6e2e14cb139d,
                    0x0028b58093bd941b, 0x0026a0eb7a0c35a8, 0x00631af3b22154cd, 0x003b7742ef660e78,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0014c64d3b05fbd1, 0x00084f95e9093547, 0x0003effa5e560b82, 0x00c95c0e2bae7028,
                    0x00267dcaaf5c6a39, 0x0000ef0d99c2b8e2, 0x005ef7993ef8e968, 0x00f4808ae4e91035,
                ]),
            },
            // 3·256^4·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006a600534235202, 0x005d1fb849475b5c, 0x005f2db4e8f8f765, 0x00d357510de1ae3f,
                    0x00a1758ed32b5eae, 0x006086eef2a5690f, 0x00dad48f2c956b7e, 0x00aa17fea9429d8f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00be2a760edeba90, 0x00fa9da34881466c, 0x00a63ac460f47b54, 0x00e06d15de7a661b,
                    0x0098ac6b3ec55f08, 0x0086c86971b3ec10, 0x00046cd178bf46f8, 0x0010edb260e5c1c8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001a4dcaa4260b61, 0x004383a1b5fbb10d, 0x00f7dd3abcf01e72, 0x00a35f66c2f98dc4,
                    0x002c873a95383f1e, 0x008bdb04dce918a4, 0x00fee946aee02841, 0x00450f47fd5d2121,
                ]),
            },
            // 4·256^4·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00cf0d7fd881bae3, 0x00f3f57cf9085944, 0x00be169eabe15e7e, 0x0098510ef0b66365,
                    0x00b2cf99416c6285, 0x001147f15be46cab, 0x00754ad3b09f1061, 0x00caa2e18efb9a25,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008030942513c4c9, 0x00431909f6adde44, 0x0084f144dd781298, 0x006c3fb7123e5d26,
                    0x000ce8d6e82607f0, 0x00740f81c0c9f907, 0x009f34ac70455eab, 0x00671856691d6eff,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001e3ac105b99b1c, 0x001f51940d15a9f0, 0x00b2cd063c65179a, 0x0049dfc04fc499e4,
                    0x00377179e94b36ca, 0x005f1fb3eefc48fe, 0x003b48b3b57cbbaf, 0x003ce15298a8c8ab,
                ]),
            },
            // 5·256^4·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0013b076f4316c25, 0x007913a094c0648d, 0x00dd5689dbb6689e, 0x00e86cdd7175cce2,
                    0x0064aaba3bb3200e, 0x00ae7dc2b580c924, 0x006a3d1c42840188, 0x00e7d15b4ede9278,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b3390d0c12813b, 0x00175019b59a3951, 0x00783b809918e506, 0x00556acd6dcf0634,
                    0x00ba4f1336c49b28, 0x001eecf59be0673b, 0x00a144409e32c18e, 0x00246ef12f79391f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c27e6632de26c2, 0x00c93018e3494fed, 0x000f1602ed13e9d1, 0x00d9909ad2388fab,
                    0x00e143157e91d402, 0x00082f703ffe7ab7, 0x00b7b09eb198283e, 0x0007360250bd2bc2,
                ]),
            },
            // 6·256^4·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0013ea5b86a938ac, 0x0047d4e072fc8512, 0x00a1929ce0e87106, 0x00da0aa26ab991c9,
                    0x005f54761c52a2ab, 0x00e5afc2a296ba9d, 0x00f60645b563f331, 0x00a071ef44d3accd,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a3a1c7376f9a41, 0x000236d328bf9fad, 0x008637545d7253d4, 0x002fdcccc8798610,
                    0x004b0171c062a694, 0x005081eebfc39956, 0x002f73ea49ad8b91, 0x0010326e3be9c04e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00be2bfc5143d03e, 0x006045915f097f94, 0x00ddbb6034f3c138, 0x004b0d11316d07e2,
                    0x00c8eff18b10849f, 0x00c3c11bd9b7ed37, 0x006a3e856790aca6, 0x00a38b00345d273a,
                ]),
            },
            // 7·256^4·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001ff3d26b1257e2, 0x003cf3aa235badc2, 0x00ad471778eb6a2b, 0x00a2bd2e7b131797,
                    0x002f26536255df1d, 0x00418f7b4021f8d8, 0x00bb1d72039e73ed, 0x00b16dd596c7c7dd,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000e584606e3ba0e, 0x0018c64ffc3a20cd, 0x003ad164240b2f93, 0x00d2bcb973a6a49a,
                    0x00c74a270621a586, 0x002be008c83c758f, 0x0081b006ccd8cd81, 0x00392bdf581b6bd3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c06d91f219623d, 0x0067d7f1e0971110, 0x00452292b2589e1d, 0x00064a5a2e60e921,
                    0x0048834945166a81, 0x006437ef433d43c2, 0x0081ed4dc6c7759f, 0x00c0ef4c3e47178b,
                ]),
            },
            // 8·256^4·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0038ba70f6b98ac4, 0x005d90f12a992dfc, 0x00d5e9c3504e3d4d, 0x00af63cb050ad7ef,
                    0x006fd85fc42c196e, 0x00f82f74057b00f1, 0x00615d501b166cfc, 0x00e851d96d12a372,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0011952cbad8128a, 0x004d6821e006ad00, 0x00bde50895ea0993, 0x00f43cd0fcd41f97,
                    0x0091dcf88f9e2d44, 0x00723a23145a44b4, 0x006bd01538e2a196, 0x008f210b96b3aed0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b0682bfbf71928, 0x003f40affa4b1430, 0x00a33aace8972bb9, 0x0073b2f165a57833,
                    0x00c8b1b077279073, 0x003d22e943e17eba, 0x0090f23cd4996bba, 0x008b77ab3c7d72d4,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^5·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bbfc06a895a7ff, 0x00eb7f133c6b4e44, 0x00f979fcf5ffe7d8, 0x00880de9673cf336,
                    0x00ac585482fa37f7, 0x00b41d1f9a5ab752, 0x005684a68211237c, 0x00e4ccb483e33ed1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c3361a80aef801, 0x0025397fe2ce3b23, 0x00cbb1e8e97134f0, 0x00a9fdfacfb0c57c,
                    0x00ce7670c650c9c7, 0x00d83a337f27f51a, 0x003fd69ea4efb5e6, 0x00b74c93210fc246,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006ffbf5f2ac9cd1, 0x0041e4ba4a7a45d5, 0x00a3494fbef88f43, 0x00389411307fe3ce,
                    0x005a0d6efda0d33f, 0x00db9cbab4f67848, 0x00d4bc1d32872ae9, 0x003acdd7319e62c5,
                ]),
            },
            // 2·256^5·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e449e00fb8143c, 0x000a7cf793afc416, 0x005cb4089335e885, 0x0050df0f693bc013,
                    0x00b52d341235e11e, 0x00e0351e805cbfd7, 0x00f86b612f9afd83, 0x00925a102e9782d7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d9644aa8ec21c4, 0x00d5a6a09ebefc7a, 0x001eba9542ac3cf9, 0x005c2a446065ed2c,
                    0x00934888a436e193, 0x0015caa459ecce32, 0x004868e9099d024a, 0x00a34a95ba9daa4a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008f2f0e1bb5cc2f, 0x00cd73a13f52bebc, 0x000789d5898b9ffb, 0x008463ea21204a52,
                    0x00f57598cf4187da, 0x008ed3b305b03365, 0x00ccc8056ee98ee0, 0x000f77cc7978eac5,
                ]),
            },
            // 3·256^5·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b44e0ea05dd48a, 0x0022c77b53e49286, 0x00300bf4344f9345, 0x001fc5de079b71eb,
                    0x0082399093479015, 0x009138c5bfe0765d, 0x0056bcd01eb7b5bf, 0x00bf47a17188aa04,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002d7fdcc0ccc50b, 0x0098a46577e368e2, 0x003c428e6e586552, 0x0097ae745114bfab,
                    0x00865456ffc1c7c3, 0x0006f5e69610f5b8, 0x000ef0a0fef71507, 0x0024a6a31d7ab4e5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006781ece6d7ece3, 0x0053617438fc56ae, 0x00c864fad79cde8e, 0x002b0d796586df60,
                    0x007a29c4a6c174de, 0x007498c264c821b2, 0x00264eecd9fdf1db, 0x000e6ff032a9ba33,
                ]),
            },
            // 4·256^5·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a48a62f4e9f0e7, 0x00cc3a5d4326804a, 0x00da38bd0c88b0e4, 0x0055908d044f8a23,
                    0x008a6b77cf3b08be, 0x00f95e2483d122b1, 0x008498674a70a889, 0x00abefa67261a08f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008ea07f8b47dc3b, 0x00910eb1d14998b6, 0x000185550cb32dfc, 0x0019ae08c15174d4,
                    0x0021f5941fc011d5, 0x004362739c98c33a, 0x004521e58211c650, 0x0022e3007e703dd7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003412192e09312d, 0x006d393af2cde045, 0x00def86b8b2d233a, 0x00ddc71ba54649f9,
                    0x009e87a8d0ab01b0, 0x008a97741dd5c2fa, 0x005b23c1b9e5e0da, 0x00c4825cbe437f79,
                ]),
            },
            // 5·256^5·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006f9d4d96a9cea0, 0x00404f4772abfa03, 0x0083e56cd4a225a1, 0x00aacd527678f2d2,
                    0x00c7ad8cdfe74873, 0x00b7b128daed9e13, 0x001899135c9b2574, 0x003b9f3978b8d4ee,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b369e3b9080c5a, 0x00a4a0910454e256, 0x00fb3c0ccdde2096, 0x00fac9f04a76eb21,
                    0x00398d2fb605a5ca, 0x00fb2c64e3657b4c, 0x00ec4138914485a1, 0x0053349809bc53e3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000d1bfecd47bfb6, 0x001a9c14c017acfa, 0x004736ba6fe947e6, 0x00b1ab06f900b62d,
                    0x003cd4a21479b163, 0x0070f992be79439d, 0x00aecf0c43ccd01e, 0x00f94446f4d7b75e,
                ]),
            },
            // 6·256^5·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0047039260021fad, 0x001123d7748030b1, 0x008d9d05d9ca403a, 0x00af2a0f2f13ac2f,
                    0x0086e1cb24813586, 0x005d43e9a42e96aa, 0x00946c61ad020417, 0x005f2f9e1970ff67,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e5b71a24836251, 0x00b1125ec8bf5932, 0x00deb371890bf02a, 0x0002b0054e876e9e,
                    0x00a6fe85609526aa, 0x0055fbeb909d47e0, 0x005892429c4029de, 0x00d553a59a866916,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ba886723579c8f, 0x00f29e48fc63c1cf, 0x00ec9f18af84bb5c, 0x007b9acd3ae47b00,
                    0x0009b9e857e63d60, 0x00d80275c31f1e22, 0x00e44df7f471c82e, 0x0053ba5113b0bf65,
                ]),
            },
            // 7·256^5·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0092aef6eb3a163e, 0x0016f0d77f2bf8d2, 0x0047859e07f4563d, 0x00d6ae1f055d6113,
                    0x00b450ea21c093fb, 0x00665eef27682021, 0x00a4e6a727801f2d, 0x0002d07e0cbbec32,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00928abfc79d6c8a, 0x007b136cb78c7ba0, 0x00b31ea50e2aef97, 0x00c542fd03330567,
                    0x00f0c383647804e8, 0x007decf06a36734a, 0x007d9bdc98b345d5, 0x00fe393d3edb0c0c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00edc5b547bccdd5, 0x005bd230297aded6, 0x007b952914f46627, 0x00c80229c6979d7f,
                    0x007d9a88c025078e, 0x0047abe2e7b54cfb, 0x0072c5a777a7aed0, 0x00578e20cbee153a,
                ]),
            },
            // 8·256^5·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002d0571c67e0d50, 0x00cda41a5d575777, 0x001356492688232d, 0x00b4cae61a5dfcc9,
                    0x00be483da5226974, 0x0062fd5716c23075, 0x00be51b85d3ea37a, 0x009bb8e4c8f7ac70,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00404a3da8522877, 0x000c4a44c284ab06, 0x00308eab268e185e, 0x00019aba29fc29b1,
                    0x0099f241ac611deb, 0x005344b7cff09d45, 0x00d8d57045d90f8c, 0x00ca2041961c6721,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00002e832e403f42, 0x0045443165524040, 0x00b0d8bd9898fa45, 0x00fe9b3452418071,
                    0x00d7985269f8261c, 0x00fdd6249748b14c, 0x004a5063448db6b9, 0x00862bebe27b12a0,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^6·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003d5d4e8390e91c, 0x00c6bcf0fc6a3b09, 0x0003469f49bce5ac, 0x005b263c9229c2f4,
                    0x002e1a246acbcc78, 0x00255bf9a1dbdb9e, 0x0007a80de966406c, 0x0087a6f61e58ed0b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b2afec24df716b, 0x00d46c8dc633a9c4, 0x00768cab337ab1c6, 0x00b32415fc776cd4,
                    0x0066736c466837e5, 0x00877e768e6a986b, 0x00e031fd35f8ba57, 0x00e5a38ea97b4572,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0069e850cdeeac78, 0x0059b1ca9606e153, 0x00a6462557b3520c, 0x00c402fd2f07aa69,
                    0x00fb5287b245ae9b, 0x00d50aa60f5f8676, 0x00d65d027cbc217c, 0x00a907d4220a2655,
                ]),
            },
            // 2·256^6·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a7d4275259bd44, 0x00caf8250c4e322e, 0x00170110c010020a, 0x0066acbb6c569572,
                    0x00edfd5b2abd616f, 0x00eb1b58d1614a72, 0x00fca720e9d49300, 0x00b343d4eb5a750d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b860d837fe018e, 0x00f721e12d6f4a6f, 0x007fa3acd8b5d6e9, 0x009adbff02fa96d5,
                    0x000e78defd3c232e, 0x009c6733f3b3d5e4, 0x008dca2b0c868650, 0x00a817698ca227d8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a15391b1e48a4d, 0x005aff191e236424, 0x00a6072bcf1a4a4d, 0x00408b04d2bdcbf9,
                    0x00c157a0a07a54a9, 0x0074687766b6fdb1, 0x00cc4c1d60dbec46, 0x00ab098994073f24,
                ]),
            },
            // 3·256^6·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0053e015b4253b90, 0x00f2dbce01e50b23, 0x00b204df8a0c517c, 0x000e735585fbf8e5,
                    0x0088b94421372cbf, 0x003ee1257247859d, 0x000ed7484c6bb8e1, 0x0062f87b1a1e89f7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003a3ecd98b524b9, 0x004021875ed19e93, 0x0082dbec748d5b05, 0x0045229def0720e5,
                    0x00e702b02c05781b, 0x00a2088cbcc257d4, 0x0057d744686e3bd5, 0x0006740a7bed1d2a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009454af5f8d57cf, 0x00f00a262cdb6d09, 0x00d4cbf57d018c2e, 0x002afcd76958f5da,
                    0x004087418b4330a5, 0x00a43e19784b2c6c, 0x00716f46250f3c31, 0x00803684e07a9107,
                ]),
            },
            // 4·256^6·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0010f7922a8ed8cf, 0x00ce6f9253ec1387, 0x006d68fed702da2d, 0x0009f8617f1d1d50,
                    0x009f5c488471ff79, 0x00bd6a3b3d94d9a2, 0x001f0c007bc4a3f9, 0x004771e0904c8936,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0004812d9dc965c7, 0x00f38234ffb0f850, 0x004b278a62bcc2e9, 0x006817fae7eb1d66,
                    0x000a3a8b269bac42, 0x00befa6ea6b631eb, 0x00d1e54d391c5793, 0x002d428dc4360e48,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0041688fe5631cfd, 0x00cca454868b7296, 0x0000dd3df7d1c900, 0x0076d224ba9e841b,
                    0x00d3a967a7e083bd, 0x00f2bb212c72dc18, 0x00703105151b7ba8, 0x00dc23725cc920f7,
                ]),
            },
            // 5·256^6·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0036f2016c2cf07e, 0x001b5c802f460005, 0x002292043e1dc80b, 0x00a2471510c4e862,
                    0x0012161e08c3802b, 0x005b8777f2839836, 0x00e1ebc27e0906c4, 0x00e6435e56ee0186,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a91c6e6601c0c3, 0x003f00d68bc019f1, 0x0024f9d38a05745e, 0x00982ee210c549a2,
                    0x0047ebf9b28684f8, 0x00e6add40451370e, 0x006cb6b23e99a3fa, 0x005d5f46f2c0c5e4,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00f92cb559d7020a, 0x00a5b7369e79b8a6, 0x00a3a3add9dbd3ee, 0x008db2f74737963c,
                    0x00488c06a26c5d01, 0x00fa8ee6932e0a70, 0x004b3298a71ef959, 0x006a6e5b56706fbc,
                ]),
            },
            // 6·256^6·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002ce3641c1169b2, 0x002d69e2a83bc9a4, 0x00c64d3513042fff, 0x0061eb7a31d9dca0,
                    0x00f3a24674d2be16, 0x006438edfb4910b7, 0x00fa7f30b7eb3d3b, 0x00877cbbe78f6771,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0069ff69323a61da, 0x0096e82289395120, 0x009fbc2d71fce12e, 0x00f44653f3fa7a94,
                    0x0073e93c3781789e, 0x00961649b3ae8b80, 0x006cde6dcb8e68b7, 0x002296cbf9e04ba9,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00776bc4eaa5c3bb, 0x005ff92ad1e8ca38, 0x00899852308b299a, 0x00fd85d426e98f5f,
                    0x000b5c255fda1f8b, 0x00f073bd70edf7e1, 0x008db8bb5b7e3d57, 0x00208baf5f79ecd7,
                ]),
            },
            // 7·256^6·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009de32e5ddf8532, 0x001153c43e17f98d, 0x00611011429cb76a, 0x00ba21b8fc010015,
                    0x004c3bd7324efcda, 0x00f262396bf4c1b6, 0x00a08957728472db, 0x00758a4b59c14e9d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002d20a72c53cd2a, 0x00393d4de19040d6, 0x0094878d7efdea82, 0x003d16eac929b0ed,
                    0x00c9bceb0f52d394, 0x002c1a2f69fe3107, 0x00c9090a2e2817e3, 0x0076bc0649736070,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008066e931f0a67b, 0x00a4b130051a1c8a, 0x00eb40588095ac3f, 0x00ec5d8315d1c185,
                    0x0082aa91662a6196, 0x009e0032f18bb06d, 0x009ca8018505bb45, 0x00df156a3afd403c,
                ]),
            },
            // 8·256^6·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b80463afa68b93, 0x00250d4d09cd3f35, 0x00de4d4dd2fab56d, 0x0058c117c755ca45,
                    0x005631c11f9998ad, 0x0009fb2e78e25ba4, 0x003aa016fe0a82c3, 0x00778530f37f2310,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002f667ca28c2352, 0x008f7a125b7d0bb9, 0x00aa2c8605751cdd, 0x00d5253d5a2c4431,
                    0x0008bb60ab2241c9, 0x003b5ea12472d72b, 0x00c18fa66d31e0d0, 0x00e7216c87d0241d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001343ce38edd7cf, 0x005666764cba5df8, 0x006422a53c206e66, 0x0034fa552c46c0fe,
                    0x002aca526b5eb09f, 0x006e4c91d4064193, 0x00c592ea85ea05ae, 0x00249ae647a12be2,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^7·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001149f02d02f667, 0x0030a42b0f16a182, 0x00ae56a8c9e4e5f6, 0x004e0df64a23c787,
                    0x0069b71c7ec75d40, 0x0078d9098a471322, 0x0002ea2b0b14eedc, 0x00f8054a4c4d0e19,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004c5df2e6e9c109, 0x003edf2f5b51450d, 0x000a01b8f72b0680, 0x0084c1923c181675,
                    0x00b46b36a7228c58, 0x00a54cccdc4a0943, 0x00170b27f8812929, 0x004fbe2525b6b243,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0095d290fde38f04, 0x00481c741aa26451, 0x007a20dda4d217e3, 0x0093b3c843c7ec94,
                    0x000c0b8d2e20342b, 0x009f537d6d53f181, 0x00df697ecd76350a, 0x000e8be18ab87901,
                ]),
            },
            // 2·256^7·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00198f3d7d1c4579, 0x009a86e0c64d7659, 0x005eef82bf5b0d57, 0x0007042953221d64,
                    0x006e06d22f2d1495, 0x00ba37195b40cabe, 0x003755e543f93329, 0x002acc46904c6b48,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b11a6cd2c8427e, 0x0086ecf7f129fbcd, 0x00f72dfe008584dc, 0x00c2b387c2237850,
                    0x0063165c574a5fb2, 0x00bebfe0944642ab, 0x00a7fba2cd124adf, 0x00361287f2474caa,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d9836ac26e93f2, 0x0063f7a15c6e6b81, 0x00ee647a35b277c0, 0x005fd66710f88190,
                    0x00778b270fc42212, 0x005632be60624222, 0x002dd9c3312237b5, 0x00e8bb8a22166eeb,
                ]),
            },
            // 3·256^7·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ed3f6e6c7bf177, 0x00aa75cc3b96a2a2, 0x002c04ebfb72a6ef, 0x00862cc436f39bcc,
                    0x0072c39d5a8ff872, 0x0043af634654fb24, 0x0023adde088cb419, 0x001b91c2986d21e4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d8e6812c40f667, 0x0039dff123f22d62, 0x007cd3becd34134c, 0x00e0b001056a2f4b,
                    0x000b385659f2d89f, 0x00db69156d319366, 0x0055d1124bdca1b3, 0x007151ed79ef4179,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00975b41c0e52be0, 0x005aca05a879aa15, 0x00cb6b76561f4a18, 0x002744716363d242,
                    0x0068c28debb56c03, 0x00fddab4681ddd41, 0x003149b2882f3864, 0x004682bd6b20b058,
                ]),
            },
            // 4·256^7·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d427247e7922f8, 0x00a9dcaa862c2538, 0x00b1ae80475f2d58, 0x0096351132c969f4,
                    0x00e8b207f0984a0f, 0x003e1b3794ec60ab, 0x00d749175fbf7e71, 0x000d31c0d889dd7a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0069fbdc7ca0aa3b, 0x007baff4213266d8, 0x0087fb71d34e3db8, 0x003c4dee26d4b158,
                    0x00a177002c88a456, 0x00cca1b71775822c, 0x00927a5cc7e3238b, 0x007ddac4e9a57969,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002187aef310a34a, 0x00020cba1aa4f37e, 0x007ada72e8cb582e, 0x0004af253b8b86e8,
                    0x007fa7ae61899af3, 0x00bb95f86cef73ac, 0x003027ae35ec5f37, 0x001c593679656fcd,
                ]),
            },
            // 5·256^7·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e10976a020f89e, 0x00740a9c409934cb, 0x0097e4125343232a, 0x009e86d7adbdba8c,
                    0x007489db22cc6338, 0x00c2be6ec5c4a409, 0x00dab7cb85de0646, 0x00c078b9dca4bf81,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0062ca41976395c1, 0x00cf5ce050f3c86d, 0x00caaf3b534907b4, 0x00fd176f3f1bd6dd,
                    0x000fccec21127e49, 0x008ca6c8843b9a23, 0x001f8c7e3a633162, 0x008d4878c19fd36b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00628db9915e805e, 0x00d8f9870d97a0ce, 0x00d939f63de7cd50, 0x008098f4c58b13dc,
                    0x0098a158bf956292, 0x008ba9a71cd5a5f8, 0x0059a34983ffc024, 0x00fc1d8da3b99056,
                ]),
            },
            // 6·256^7·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a2f5c4c3948e25, 0x005ffb5f09495aef, 0x00206dadc95a06e4, 0x0028effbba2a405d,
                    0x008b46a1066b3f62, 0x003e15d24b6d6322, 0x008238459b4df448, 0x007f8bc61473ee13,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008696341425a3b9, 0x00c5f97104723a49, 0x0045e3ed4dcb2b34, 0x00405ce4fb194b87,
                    0x00fa828b5a3968fb, 0x00d01f4ce0d3a011, 0x00b38b1e37208256, 0x00b52953d085d48a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0095dd1518c519c2, 0x00bce3ac0837d62d, 0x00af062ad4d6a57a, 0x00675f3460fce42f,
                    0x00def8354ba2de83, 0x00e796bba2ac1eb9, 0x0009cf7503958de1, 0x00066ca6465acd99,
                ]),
            },
            // 7·256^7·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f3985303f67f21, 0x0099b8a052db7941, 0x00366d68381f2faa, 0x00ddb419a104c763,
                    0x0015c7ed49a8138f, 0x00bd994b48463985, 0x0096f765995e49d9, 0x00fc4a4f4376ab41,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0011c74872dad135, 0x00b3a292d0594c9e, 0x0071b422bf03e17f, 0x00bcd748751a3a64,
                    0x003c8b0e622db1d5, 0x00acc569366be77b, 0x00054fcbce258bad, 0x00779e131e0ad73a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0058ac65fe476f2c, 0x0072811466cbc8a8, 0x003fa10825b2cc31, 0x00780c0a19f09faa,
                    0x00729c5f9616ae4d, 0x0018571d00f63216, 0x00ddcf288ef9c1c8, 0x00363b3341b67cdf,
                ]),
            },
            // 8·256^7·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0087f755b88b1ceb, 0x00118fa5b75ab792, 0x00bf8c514eeac2b9, 0x005ca866b3ef063f,
                    0x00ad8f926e2e6b70, 0x00340605ebe22725, 0x009c581c84df9abb, 0x00b5e9300a6073a1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007cd5f84b3de8eb, 0x008d88aaaab4a6fc, 0x00ebd8fb559ba9c2, 0x003f6cdf954eaaf8,
                    0x009cc0d00b5cf172, 0x007f1bf402503eb8, 0x00b9c115964d8706, 0x00181c0f00d6c009,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009878bdbc49c49e, 0x00ce6461a6e2de0e, 0x006eb620bca4ae15, 0x00824a752d5e08df,
                    0x00836d0b7c0e3e06, 0x00c25b464b75c124, 0x00417b8e6955b7f9, 0x0067f4b9fcc89e8e,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^8·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0097304a5dc8df8c, 0x00acf90da1eabb3b, 0x0010bbeb4e7d3bff, 0x0065154257e9331d,
                    0x00eb845c9afb1ea6, 0x00ede5a1575c62ef, 0x005b522718994251, 0x00e5c5dcdcf641c3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007b9881b2c7413a, 0x00d5151e6b3b58db, 0x00827ce86b0f1a8e, 0x00a3a56c33c66d01,
                    0x0043261bf552083c, 0x002d4d86cbad00f5, 0x001868a61d6b5ac3, 0x00380b01742829f1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00645d27664ebdcc, 0x00fe185a1e1603d7, 0x000918728cadb1bb, 0x00a205d52c5ac1c8,
                    0x002d2b8595398bda, 0x005b30368ddd817a, 0x0037ddda8ba237c4, 0x00e1fa497b83d060,
                ]),
            },
            // 2·256^8·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0076e85aa312cabd, 0x00ae8d65f9e5c71c, 0x008d2c3244cd1245, 0x002c140b263c3828,
                    0x00e77fbd07f0b8a6, 0x0020b443058d3c3c, 0x004568eb2bf1ce8a, 0x002e5f301f229ca4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c6f3b7891e65d6, 0x0068af5beb773b38, 0x003020983a805cbc, 0x00285c841f716123,
                    0x00ac61fd8de8f715, 0x00d17510f5754d25, 0x007b8cc871e9e56c, 0x00b05f364c80716b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008d4cc95047612e, 0x006c6710db748e36, 0x0067dfe11a38a242, 0x00e9c84607e26326,
                    0x001960516b41e95a, 0x00500460f07fd076, 0x00544af6389353a9, 0x005c82cc12a6d3f1,
                ]),
            },
            // 3·256^8·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00218c2bb16da409, 0x00d7d06a5360450f, 0x005a0976abf43287, 0x0051cf6a372cb903,
                    0x00601d9ef418ba9a, 0x00cc829b12498746, 0x004d9cb82b4af73d, 0x002fc2791053b0ab,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c49be8c8aa6a98, 0x00017359e31f89e8, 0x000e8bb893dd575d, 0x0071deeb322094cc,
                    0x00ecb5326fefbbf4, 0x00964071a72adf07, 0x00c7dfb7ad505946, 0x007f9e36ffe13438,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b76e6b05c485bd, 0x008e3c7e68781a39, 0x0041e67dba53f5ca, 0x005ca97d8c8c43e2,
                    0x00d09492436c6c2d, 0x001aee95571f14f5, 0x0099fe1e86ea4369, 0x001ecfad339322f7,
                ]),
            },
            // 4·256^8·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f7154cbbf396dd, 0x00a253af9d7f1c1a, 0x00a18db9996522fb, 0x00e1ffafdf89b97f,
                    0x005ce92405f8f583, 0x00fb2c0df9cc8a72, 0x009765254663a158, 0x00314b3c0df13eef,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c503ae207de91a, 0x0053cb58b2cc2b5e, 0x0055124fc85fc0ae, 0x008e8ed22e406a88,
                    0x007913f374e0535b, 0x000101dbb5508c43, 0x004b986c1172980c, 0x00d803c3861440e1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0097251c8732d255, 0x00701aa16288fdde, 0x00243179e1517573, 0x00a5bd59a06bdd88,
                    0x00769f7f7d14f8a4, 0x003cd9cc8237b1fb, 0x00a7e10274dcd9be, 0x00111949f35fc4a6,
                ]),
            },
            // 5·256^8·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00dfaa620110839d, 0x0012afdd609e786e, 0x00b11be4a8900486, 0x00459f67ef4c0b1f,
                    0x0015b2c22535c378, 0x0028e87eb952bce2, 0x00873e401437e3c7, 0x005535d7cdcbc289,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009866921749acc5, 0x001ca62e68ebffd4, 0x002649cb87284377, 0x00f9db22dec7bafd,
                    0x009101548171a40f, 0x0065d2a20a867068, 0x008ad1cba76ee8e6, 0x008077d33a86c434,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009d423ffba57c50, 0x00a39019283ee030, 0x00bea94f6327dc4e, 0x00828a3aad6f9b63,
                    0x00d36c76c938087b, 0x0012c096aedd2fb9, 0x004783ef81b6aefb, 0x003e6986f650f977,
                ]),
            },
            // 6·256^8·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c18e013579931e, 0x00eb868e9b44e84c, 0x00a2fb195d140a89, 0x00268e5d14848ab0,
                    0x00a834bf8deba02d, 0x000cc23e83dee6ec, 0x00799c64cfa306fe, 0x00fa4b754042cdd8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f81d43029e04b3, 0x00ed64ec6891ffe6, 0x00089e1c1f3b7a66, 0x0075ed94f6c162f2,
                    0x00dbeffc1abc8bd0, 0x001324377b670eb7, 0x00f5dfb3625e5703, 0x00ab972e02bb7ec5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c585559bf65c96, 0x00c7924d106f6e69, 0x005c5f8292c5aee2, 0x0026efdde7308635,
                    0x001b6b5ea65779a6, 0x0079fe4fe736d9ae, 0x0083fddec898c183, 0x00e702c491369226,
                ]),
            },
            // 7·256^8·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c3dd4e95879077, 0x0012e41cc54f8c7c, 0x0015cc35399a1136, 0x00b7e31d4404696e,
                    0x007e181958e63f51, 0x003a87f631685bbd, 0x00e7f4cf1b17b1ee, 0x009fd3e0e4ae53be,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001777ce76c4bb51, 0x00f9de78c1d6d3d3, 0x00472108c6db9721, 0x005f6628e5e5537a,
                    0x00f80381914b171b, 0x00b24183a0bfcbee, 0x00781b9b6b152a21, 0x0003377b4d4305b0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005bd00c00d7d2f7, 0x00c3a18ab8aa7167, 0x0063c1546d02d5de, 0x0006c42db2294e37,
                    0x000e2559e2ee16a1, 0x00c856ca61417bda, 0x0046ee26713dfda8, 0x00d1ac77b4b5ae19,
                ]),
            },
            // 8·256^8·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e9df9120587050, 0x0075b344f1598017, 0x007ba48e87d625e8, 0x001134cbf4bc32d5,
                    0x00fef9d054f7059e, 0x00adba06a0c0c53d, 0x000e7207a114e1e8, 0x002e81ba19c54ab7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005a3c31d1eaa4a2, 0x006f31a26cf118f6, 0x003de30aaeb469bd, 0x0057d3357ed50084,
                    0x003c6baa13b5cc5c, 0x00fe44558ccb01ff, 0x00001d904a0af58b, 0x0090f08445eeec1d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ce61d8671fe9ac, 0x006cd5af2f2fb770, 0x00df6f9980fe7955, 0x0003327ca3dab2b4,
                    0x008aea1fcc61c185, 0x004a0486dda2072b, 0x00819f339c9a2b00, 0x0097a76b65575516,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^9·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0001f118f74660d4, 0x00edafbdf4a8fb1c, 0x0002f56f3f70d2d0, 0x00571045ff4551ae,
                    0x008a70e892f608c5, 0x00d6283513f8a106, 0x0028238a35066f8e, 0x0076fd5620456d2d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008ab547a8fbe4a8, 0x0006a4bf522281f9, 0x00539bcfbafcd91b, 0x00cf9e780a4922c1,
                    0x00d64ccb30660a90, 0x002af6f515150754, 0x002a594174dee630, 0x0007053661909a6d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0064fc33ba0582d2, 0x00a5bd6e61802663, 0x005948f9a128d78f, 0x0017dc25f3040096,
                    0x00f1fbd017fbf35a, 0x006021b5fb1698cc, 0x00286f9bd6a9ec45, 0x006308dd6589498a,
                ]),
            },
            // 2·256^9·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ae95b7d4116993, 0x003c80023752568b, 0x0062cd9fb6b23ffc, 0x00b9f7368b60560a,
                    0x00eb099af695864f, 0x00d88bf5d525004f, 0x001925031354b450, 0x00fc432e5ec651d8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007efb1ca2583904, 0x00e37101c06fc20b, 0x005510df10fb7c73, 0x00547fe931d7f513,
                    0x004cc79306a55d3c, 0x00e6cf2372385538, 0x00ffee7a256f667f, 0x00cf5f489141d0ec,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00544fc7c2a91351, 0x00c22b3272e6691d, 0x0074553d3e017c8f, 0x007275d8322b3efd,
                    0x009a63834b1dcad5, 0x004bb64bcdfb9f33, 0x002760975bb2a118, 0x00730aea05d9c185,
                ]),
            },
            // 3·256^9·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006fd69157ef4979, 0x00d9b80451ccea04, 0x007b2f06de1c2ba1, 0x00301c429db02878,
                    0x0012d4f05f733344, 0x0027148ff47b4e5d, 0x00bfd18ee4dc07ba, 0x00ad17d9d64b822d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c016f6a080e8b2, 0x00663ec11fda0895, 0x00dea50d87c197ea, 0x00ccef929236aa01,
                    0x004815db25b4681a, 0x00fb55d248675481, 0x00781378e3acb2d3, 0x003992c0f7942d22,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008d948996e4e638, 0x00c42b2065d5c14b, 0x002ff48f1639e033, 0x0075e1df5f4395f7,
                    0x0043486abf9472df, 0x004d7ea3f73793d4, 0x00a184711b90f149, 0x00a8f4d2b46b5c42,
                ]),
            },
            // 4·256^9·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b67f06624b14f0, 0x0069e185a724437d, 0x00727cf86a67330b, 0x00300a04800686be,
                    0x00c22988192b19cf, 0x0014a5a9b9d4e5ee, 0x009efd8e943e8db5, 0x004b358602e280ee,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005cfcab17c1cece, 0x00d4728400f6eb05, 0x0039825a372a06af, 0x005b3845c9cb699c,
                    0x00d0a5a7708a9f02, 0x002e3f7ac93765e3, 0x005d9384051ae312, 0x0030aa2796683b10,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004044dc07d2624e, 0x00f94e30698fa17d, 0x00f8ad090a23d7fb, 0x00e692d9b977c61e,
                    0x005bd4b6d7922932, 0x001a33110ca8e22c, 0x00c803026b989d72, 0x009a35686b468971,
                ]),
            },
            // 5·256^9·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0012baa09fc161a6, 0x00bd4ece08f8dbfb, 0x002a8331fd743ed3, 0x00b4ee2af75a1c9b,
                    0x0001aaf8cb4ec922, 0x0073bc08f9f475fe, 0x003ce25a36fc744e, 0x00bc8e63cc13b238,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c466602a44289c, 0x009061541687d8cd, 0x00095f71c5fa05fa, 0x00a0d9447a930190,
                    0x0041933b1fd4685a, 0x002a2e1807945761, 0x0093160bc5696a1f, 0x0093987a88a543c8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00eba85b14576e38, 0x004dc63b8c33a49a, 0x00720341119c7990, 0x00bb1c2ba41dc67a,
                    0x0069183a7dacf8d9, 0x0070f2f756df30c0, 0x00caf228f165ef4c, 0x007a71954a986424,
                ]),
            },
            // 6·256^9·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d296ff61f081ab, 0x009254f8a8806af8, 0x000dfa3ee6792c77, 0x006c6c19ce5f4991,
                    0x004a48c6418aea6f, 0x004e94a49e169ca3, 0x008f2d11cd36c529, 0x009fc01f0476182b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dcf63b287084d4, 0x00acadd5bcca178c, 0x00cec54d1b4fc92d, 0x008258470a17df96,
                    0x0043480258740a72, 0x00b2852535243b2f, 0x0025a24fdf7e57d8, 0x004d9ce48033eefc,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00900b2fa88eea5b, 0x00e21d0af69b01c7, 0x00d4fcadd133dab6, 0x00b1aa1c5bf10d2e,
                    0x00f59e6268eb7689, 0x003c33668056fd84, 0x0097ac9754bed601, 0x0061373739b8f1c2,
                ]),
            },
            // 7·256^9·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004113b91b1e9fee, 0x00250a11ed1129f6, 0x001a462417778688, 0x007f29525bb89783,
                    0x006d8e8a7d4a67b0, 0x006a97c02569ff11, 0x00acbc144ff2d74e, 0x00e802df69540e12,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00fa509a14c6046b, 0x00d6c91b53bc5cba, 0x0067661f85330937, 0x004adc24cc5100eb,
                    0x0037568b0ec09d2a, 0x00f9e630d6fbce0c, 0x00976d5463e9a66e, 0x008859a2b35f6bbc,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003c91005abbfcae, 0x00f203191920ad14, 0x00a76f018fdab0bf, 0x005a1edabd47d041,
                    0x00dbd18a25958a4c, 0x00e44d6b51b258ff, 0x0073723d04ab507a, 0x0093a6f3ae3d0cc9,
                ]),
            },
            // 8·256^9·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00960efda638a17a, 0x00308070867626d5, 0x0022db39f4eb67a6, 0x000c3ab5e4989ff5,
                    0x001c0bf0c685bf59, 0x003cd6db01093841, 0x00639e4b6b08f1b7, 0x000d72a3abd38353,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00918fe9e8256884, 0x009feaae30a4f7bf, 0x006854c9096456dd, 0x00522d7b6fc5334e,
                    0x00bf64f5bebe422e, 0x0016d210b0df5477, 0x0063a3fb9fafce5d, 0x00a34488d0c0cb50,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0041e444f1a58bc3, 0x00b95b6917e375cd, 0x00df57cebb82eebb, 0x00680866ab129c2a,
                    0x00181e5dee871b05, 0x00287561994b2214, 0x000918b6361c65e7, 0x0058bc3530efdfa8,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^10·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00faad824df3d3b9, 0x000e66c01d1b9b6a, 0x0061c72a0c961e89, 0x001180b490cfb4a7,
                    0x00c3f6535c0e3221, 0x008db733e3bd9ac1, 0x00c465a32b7fc74a, 0x00574406b63a8388,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d09c3648f5c107, 0x00f8044864d72adc, 0x0021ca82e47aafd0, 0x001a128402b34909,
                    0x0097790f417a02b0, 0x002ac1827cec4812, 0x00c73ddf7b8af58a, 0x00a63b5d2322df3e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005701041dbbc716, 0x00287e2eccc60e7e, 0x002031d62d48ede1, 0x00a22c042181ff33,
                    0x005ae94ad848a875, 0x003dd77b33533d6f, 0x00cc54d28c2fba73, 0x005aeead53089933,
                ]),
            },
            // 2·256^10·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000cd025bd8756a4, 0x002329862c65bee0, 0x00275ff576e53fd4, 0x00011f0f2e1304ee,
                    0x001ae83948b691aa, 0x00395383e871e90b, 0x008727dda6a4947e, 0x00d93dafb2eb5a51,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00345f36911c5a36, 0x00a39b0cf7ad321a, 0x000b7df7ed851c13, 0x00123d4f07ceb106,
                    0x0019969ff1197a87, 0x003590bcc3165285, 0x002f48f71904b952, 0x00903feef3e98d80,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00379ce64ec7567b, 0x002eaa72caac974c, 0x00a634e1dded7c12, 0x0024767230362225,
                    0x00edd8464d3777c8, 0x00ba80c0bc65f1a2, 0x003110bb90d993e5, 0x00601bdaaa5f978c,
                ]),
            },
            // 3·256^10·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bc9bbdb4a61212, 0x007ce020bad99cdc, 0x00bfe2a13048690f, 0x00f542acbaa854d1,
                    0x00ba464e4b0ae8c7, 0x00c6cd17cb61f44a, 0x00f1a445d5125fc7, 0x00e9ed8af1a85813,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009d2dc01a9987ca, 0x00a3c1d9d4d1fa19, 0x0050520a3701617a, 0x00c97c0fae186e36,
                    0x0028a3083c4f66ca, 0x0074df1a72ca170d, 0x0021a23824fe7911, 0x004017582423a034,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ad391988da04fb, 0x00d792133d8877ac, 0x00ad4e2b1c412e63, 0x00c0b705e826da0b,
                    0x00929ccf3a0e4086, 0x0081e62a25c07e11, 0x00bebadac7ba65c9, 0x000046faa6a4fc0b,
                ]),
            },
            // 4·256^10·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0052c7a521e163db, 0x00807173d6eb5ffc, 0x0000e091124a37d7, 0x0093d0b6579721f9,
                    0x00cf6fb763c9d66a, 0x00736992ac0c61a4, 0x002e0e6fa2013c16, 0x00c2b653ea2cf7c2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00be35d518b679d8, 0x00ed3a553c9b384d, 0x00749b85996dd453, 0x00d2db354e53cbed,
                    0x002850f02dead660, 0x00e879cbdbabbd3f, 0x00835dd8e76159ca, 0x00dc20890bffc984,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bc44d6f31d52aa, 0x003da2f00510caf0, 0x003b7343b65aff0d, 0x001835a7b58425b1,
                    0x00a133c4fb00a7d3, 0x00a94c3fdc5ff1c6, 0x0085171567a5cb92, 0x00f058e43da9d926,
                ]),
            },
            // 5·256^10·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c968c236252124, 0x00dc94cc84c7bde6, 0x00544afd273d8b6c, 0x00cd15c152040a19,
                    0x00d8dc71c0b96135, 0x00a46ac0e74be2a4, 0x008d49058b71d376, 0x007323c459e4418f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0036fc7eab9ed28e, 0x003a30acd37f0009, 0x00c1856c2e328203, 0x00f01a2dfe82e97f,
                    0x00a7271377b38681, 0x004d043efa2443bb, 0x008c66174cf682e3, 0x00550ff9a0297ce3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004c3d485db21e75, 0x005c0276eceb1fc1, 0x00b0d86d46e7a353, 0x004a25ada50a4e8f,
                    0x008f29fc5b2f229e, 0x0007b106b43090e2, 0x0014b7b470724b01, 0x005127bbc88aa68e,
                ]),
            },
            // 6·256^10·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00adc0f9c1424c56, 0x003c36b6517c9298, 0x003137c9d39a8cea, 0x0039d69552efa3a7,
                    0x0034ef478fa7f58d, 0x00c869de2cc9cd27, 0x00bcd66e1c55b770, 0x005c2da35eb1ff42,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c8463295234e43, 0x005e33ca9c35307f, 0x00e9b5c305c2f0b7, 0x0008aff7e62489eb,
                    0x008d47dc17d22770, 0x00d2498b231f7f98, 0x00e27df1120685e9, 0x00e839b12b89863a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b042b958073f63, 0x0070239aba5ab898, 0x00e23a781083b161, 0x007e3e948dc7e21f,
                    0x000ffdd4a068e704, 0x00896a73e20bf463, 0x00732d6cb90a7ce8, 0x008b0f78ce669e1c,
                ]),
            },
            // 7·256^10·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006d0d4bd78bc932, 0x002cef5af8a32d97, 0x000c8a9f184603d9, 0x00e328316c954dab,
                    0x0068b58a88b90261, 0x001ba4ece6444705, 0x00ceb68612e8ebb3, 0x0079d215c28fe492,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002a5e92b7f7830b, 0x0054891a26b8eb06, 0x0069eea62eee2584, 0x00eb5f6c1829e158,
                    0x0019524d20a83ff1, 0x009d28572a7b1881, 0x00bb47a008582050, 0x0019844cb438095e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0080e54791947011, 0x005b1c5ef97e4c6c, 0x00a6e53b4ec74768, 0x001f4dd89ec40dd7,
                    0x0054d7485a159ab9, 0x0090135b3280244d, 0x003cb0a7819a5149, 0x00a2f7132cda36ab,
                ]),
            },
            // 8·256^10·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bb1cff722388a9, 0x0032499ffd98a1eb, 0x000e8df6ad4e6b6a, 0x00c48b453bec807d,
                    0x005ea64d4624646a, 0x00f037ac48ef81a3, 0x0076654230c0072d, 0x00b1de51e82cde45,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00bd63639688e17d, 0x00eb349c84b8998c, 0x002197a39e82ab24, 0x00940c7593c0e18e,
                    0x0093d4ede5d697d5, 0x00849609097655a6, 0x00d5600588750280, 0x00da8814d0785c86,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009a863773447db8, 0x003b95742ebaf757, 0x00b6153ee1b43b8e, 0x006e7dcb6f2c281d,
                    0x00d6c587ea0071b8, 0x008a9ed7cb8ca190, 0x00644a59ae217b9c, 0x000e541a40465708,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^11·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00349ce5f91f3576, 0x001e49899cdd369b, 0x00f2bb52a0f9876f, 0x00bb8a36bc8752c8,
                    0x003d33eae89f48aa, 0x005becbe54258666, 0x0001f98133c78d07, 0x000d737f50d8dd38,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a8f0287dd810a9, 0x00aa12266f48c113, 0x0050997e8d4a2b1a, 0x00626c2fa55fe9d4,
                    0x00b1c7ff9461bfa9, 0x00a82d9be312eff0, 0x00e04535892d28b0, 0x004a535e9cf15218,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00cb450620b586c4, 0x00592d09f32ebc98, 0x0067aae0ccc00de5, 0x00121204f46f5eb6,
                    0x00d782a21b50d70c, 0x00ef79c4250e91d6, 0x002a91791d8eaf5d, 0x0015a2f60cd14f52,
                ]),
            },
            // 2·256^11·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ef766477622d40, 0x00a18bde84729039, 0x00a74f192a4dc537, 0x006c298765bdfa25,
                    0x008465120ea55171, 0x00ad537a1126a525, 0x00963d48f96fda9c, 0x0040db8d5b210798,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005e45257a926446, 0x00609bb102e1ee2f, 0x002d22c017d2c5e4, 0x0014f191f1dd4f2a,
                    0x00dc2c557c75eb2e, 0x00b8b4a8d31aafdf, 0x00df1d2343b46189, 0x00253e07210eac2d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008969b3add03a50, 0x006ad770ea774d7d, 0x00492ca92a7b93d0, 0x0088706c720ef4ec,
                    0x0083a8f9c8176505, 0x00984ce34bfff0ee, 0x007223544cd58175, 0x00f675761083d382,
                ]),
            },
            // 3·256^11·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0006fa7ae5df04d1, 0x0004efcbe2c0bfe2, 0x00a193a5dc449909, 0x004fea415d34db7a,
                    0x00233beea185201b, 0x00d0f844a8ee5ce8, 0x003d388145acb63c, 0x0035a1bfca4e5cae,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d8b260ce10d794, 0x001c7dbf5b51eb7a, 0x006feff49315760a, 0x00e796ae5638f5b0,
                    0x00d9853ae768ac2d, 0x00e43fe623441ba3, 0x00a8086538729543, 0x001358894fa4daf4,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008778a1d868422f, 0x0089533bd726e247, 0x00b14cdb2bd066f3, 0x0031885a8c8217bc,
                    0x000b87d4e67f61b8, 0x00ba0ab5e76a7401, 0x00891bbbe0fd3952, 0x00c464c124863797,
                ]),
            },
            // 4·256^11·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0040bf8f5f07c0fa, 0x00a22830233d7af5, 0x002b6ba36413af2f, 0x0085f33ab5dfc7d1,
                    0x002860d48d10f0e3, 0x0058f36939c96dc0, 0x00774a0b08f9a5ff, 0x006bab211cf59321,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e1e53641f35347, 0x00039f29ffa174de, 0x00796e865deba6a3, 0x0094708885478886,
                    0x00b09903d13ab77e, 0x004f83e11d21ae09, 0x00792692d73baf9c, 0x00991b670da33440,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001f055d969abe49, 0x00485db0cd1746f6, 0x0007b271f76bb74b, 0x00e7dee2c4f550b9,
                    0x000da430a097c9f4, 0x006f76c2a58db263, 0x00688620db1e3420, 0x00bfb5f8e8c64baa,
                ]),
            },
            // 5·256^11·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0029cae35825fdf9, 0x00b6766272ad03d5, 0x0081d515f99ff98d, 0x0043cffd45da333b,
                    0x00b35a8349ace500, 0x007319c2d649e8a7, 0x00b532331096c880, 0x005ee4e7c0c43b07,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00499327636483a1, 0x00ea71390722c26d, 0x005035fc71ba6eb7, 0x007fad24aa3714d3,
                    0x008f226c67989bcc, 0x004142751cdd97d9, 0x00355e866a732640, 0x007c79532b149a43,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00835a27cf2879ad, 0x0068822814c9774b, 0x0026a78ff958279b, 0x00a0ff1abad26cf1,
                    0x005a6068ffb98a7d, 0x006691da5eb76f4b, 0x00582d11580cf1a2, 0x0052f0b12d625487,
                ]),
            },
            // 6·256^11·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c2ebb1f26b4c29, 0x00ab2cee73aa8aff, 0x000482ad07cee970, 0x007b1119fa9f4899,
                    0x004ce6fda2240b86, 0x00e3e53f04c09528, 0x00b1759c38ba223b, 0x008d90404b39a89e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00011088c27a0661, 0x0007bd4dadfcb1a5, 0x00e203064ab447ef, 0x00c44717a297acd7,
                    0x002413c31bdb0a1b, 0x0014521402538354, 0x00767893d21212c3, 0x00ad3babe2f672b0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0034dbf980ff791a, 0x001acc18c06c4d30, 0x005e35bf8af61763, 0x00522950f17a9cd1,
                    0x00d83ed4c60f39df, 0x0085a674aa4c9d0b, 0x00f4699c9923dd5f, 0x00a40b8b02e75994,
                ]),
            },
            // 7·256^11·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000d31ec757559a0, 0x00db178f5647b693, 0x00e2081d31beb3b2, 0x00704b5e0dcc683c,
                    0x0033d20dfd99c744, 0x000a1cf143508d13, 0x0055aeea7be42e82, 0x00d6f85cd4282273,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c11692cb58bed9, 0x00cac0d198c00006, 0x003d410cbc0ce447, 0x009806497cc5e5f9,
                    0x0094d214e17c9e66, 0x0041fff7c21e4e01, 0x00c6f199db9b47b0, 0x005667b42e3fe5bd,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00413502c5ea2c98, 0x00e9942ce7dbb041, 0x0091ff68755f61e1, 0x007d60c49b2fdc2d,
                    0x006e669a7badd90d, 0x0012ad2cdf237854, 0x0020d59432549025, 0x003c9cbf9d091017,
                ]),
            },
            // 8·256^11·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b8ff539ed5d170, 0x004fe9a799c9dc90, 0x00b0b40837c7850f, 0x00e09d917fb5102c,
                    0x00e3eee666691723, 0x00cbe2d5958366c5, 0x00f780b75b79eb97, 0x0048ba58b179af0b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0052d126080f012c, 0x007129b8cb74700c, 0x003fee23da4ef909, 0x00362987cad179d7,
                    0x00e9e8285d49e45a, 0x008eea5cac28c614, 0x00eda4cf5ca7a57f, 0x00fe55c026bf2c82,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0060d309cf291f36, 0x00b55fb08a7d600a, 0x009ac8e2ce0bdd07, 0x00136fa494bc89d2,
                    0x00d6f0f895738e30, 0x00197f43e2bbca9c, 0x00e4f12472e94922, 0x00474e682f40061d,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^12·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005d5d7a54b21f78, 0x009c130d7998b77a, 0x00037586aa494334, 0x00d22f764dc60d0a,
                    0x0000c1bcc9833944, 0x00b62e12bce0a284, 0x00aea7ec9e37f0e5, 0x00209d829e7b6694,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c1bb3b7f048795, 0x0065b65a5c52763a, 0x002edf1087018c13, 0x0007e0d024215b83,
                    0x00f8a85323cc73fb, 0x00b7c8b5fbb207d4, 0x0094175a08451f05, 0x0091e0e07d5c38f2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002258600437c677, 0x00dcffbd6ca36673, 0x0038666e03a38b04, 0x004804469229313d,
                    0x00d6d83f4f2c00e1, 0x003d6578be4faf80, 0x00593bf43b23e916, 0x006b7427682c02e9,
                ]),
            },
            // 2·256^12·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c4a6cd62628ad7, 0x00f582eade4ef697, 0x001d0dec9d2e8704, 0x005d7362af2cd92c,
                    0x00c5bf3fb318b6f9, 0x001588db16447fe5, 0x00bcfd72c995e888, 0x00b5c8830837550e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000f605105720cb2, 0x002c06ec5f06ce3c, 0x00fd258c17c9b07d, 0x00e39910dcb1bbc6,
                    0x0086aae6107e0e83, 0x00b22b6492c8ec44, 0x006440217871aa8e, 0x005bb3abfa7cc526,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bb9fa973cc50e6, 0x0067a0ad9d8e2b1f, 0x00d51451c5637609, 0x00de0f775effc4df,
                    0x003d908659cdcbd8, 0x0066721a33e78431, 0x00d3de226df2ff8b, 0x00cb1359392c89b1,
                ]),
            },
            // 3·256^12·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c38563d5772dfe, 0x00f96bc718541c6c, 0x00b27885c7fe300f, 0x0035c07e614d4997,
                    0x009c466ecd6d6bee, 0x00ef6799d817a354, 0x00f5b22898e83486, 0x005db8cff2380daa,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00309cad53f99c4d, 0x00b485be74864c92, 0x002a61ffcc42be66, 0x004e0310221b8e94,
                    0x00f34f31549bd1a5, 0x0019993415718646, 0x0041007d7b7118d5, 0x00589895f6001b00,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009c7869df273e2d, 0x0099f21c99a58a26, 0x009f6917cbd6c346, 0x0086e1ac3dc45b68,
                    0x009d3bdeb48a743f, 0x00d30cca44cd8ea9, 0x0013e81af8fb4477, 0x007fb5b697bb965a,
                ]),
            },
            // 4·256^12·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0092b75aa46cb9ce, 0x00011de5a1b9e0a8, 0x00a9603f9a8d9a93, 0x00d4f913aaab4e93,
                    0x00d4492232d32822, 0x00bbddc931d065e1, 0x00446cda0efee1be, 0x006364d0f805c71e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00383b0151edd2f1, 0x0053593e39176ec9, 0x00470c41f8219f9e, 0x0022356294234661,
                    0x00818a1566601dff, 0x0019918d0012cea7, 0x0024cdab66000989, 0x006d40507681c42b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d7f1c8d5873daf, 0x007f91a81c9a67a9, 0x008efc48c7bee68d, 0x0060f94ac65e2089,
                    0x005f369aac25accc, 0x0057a313ca92122d, 0x00a8c5dfc32b9439, 0x00a09a49e349c2aa,
                ]),
            },
            // 5·256^12·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000fb5d8e56f76bd, 0x009c516ecfc6a278, 0x009c2c76edb25149, 0x001ae7142846a878,
                    0x005a64d5d34a4a44, 0x00f90f8d3b348930, 0x00fefedfd164ef1c, 0x0034d2e93d5df506,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0075b1c8b2e0632e, 0x0091450164352e72, 0x00ce675a91960559, 0x00439c0e0aec9541,
                    0x009000a058ad0bcd, 0x0025ed183b0d426a, 0x008c1ebadcbf76ea, 0x007a51df377d216d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0092909d074a47a5, 0x003610804f7588ac, 0x005e977e9a407928, 0x007a7823ea3f7a7c,
                    0x0038a9a198322fd9, 0x00b5d6d8da910c3b, 0x003fbfedcbf108fc, 0x00e87b27898e68b1,
                ]),
            },
            // 6·256^12·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0094797c44b9ecd5, 0x0003dd9d7052d354, 0x009435814addac17, 0x0032f54b3de98815,
                    0x00109265251ac7cf, 0x0001ce3c2c786841, 0x00f6e7f83d76e1a1, 0x00c973d63026feef,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f0a82499c345c7, 0x000a2cdf33109418, 0x0042f8c21cb19d68, 0x007567f041e7927f,
                    0x00df118af0333b97, 0x00dfde2795bbfee5, 0x0006a174b36e433c, 0x0064bd27ee1ab167,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00199272190b1fbd, 0x006dfa1d82a825de, 0x0055dc98a76bdb0c, 0x00d94a1f1dff70e9,
                    0x0009075a23410c6b, 0x00069c2d9c8a42fc, 0x00ffddea028a7851, 0x00d4515b19974f75,
                ]),
            },
            // 7·256^12·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00dda6823aea78ae, 0x00386521e10c29d4, 0x007c37fc36212a98, 0x00caa19728e3036d,
                    0x006989f412ce44fd, 0x002e12b6586322b6, 0x0010461e8125b9ed, 0x00298d04b1a5cab4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c0a8ca2b600173, 0x00ed86c91b5d0dc4, 0x0016baa2fa98716c, 0x009421af3788de50,
                    0x00df6ffe6846b459, 0x0097178a25b2652f, 0x008e236cc1f1be29, 0x001a079f8d57b3f5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009dcdc70d87f09f, 0x007d87a4943d6e99, 0x00eaf9ac605c707a, 0x00fa74436b62d3a4,
                    0x00c97cbddb04996d, 0x00ead3012db2ebf7, 0x00b8f669e04e0826, 0x0013874188b62f59,
                ]),
            },
            // 8·256^12·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0088d4ddb6fd5920, 0x0007848b67d2da0a, 0x00214fd8fe9f72b5, 0x0033fb48275ec4a5,
                    0x000681b9da0b8b37, 0x005f32f965ab22ad, 0x00b4d66c6bcc00b2, 0x0035015a3e235a91,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f32efe0af32527, 0x00bdf956d97b6423, 0x003ce1b7b9bd14e5, 0x0086329219152fbc,
                    0x000074e4a56558ac, 0x00bfe01f65109938, 0x000d69a8ac63c91f, 0x00665c95fd8715ed,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00be9db68bf66be0, 0x00288ef18f124c60, 0x00df9426e584b1df, 0x00069743029cc5bb,
                    0x00abe5e693edeea5, 0x00065714eb2049b7, 0x00b49ab80d747deb, 0x00dc39917421b394,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^13·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a5e211d72d88bd, 0x007a86bda3174cc9, 0x003f1c61ad7685bf, 0x000f1555b00129a9,
                    0x0005835d458afa40, 0x0009f497a437a5e5, 0x00af98cb87b495fb, 0x004b8951895a484f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00600584299884a1, 0x00db5b423ae003b6, 0x00e6239aa3a026d7, 0x004171b28edf7d53,
                    0x00881b619ac03e67, 0x00aa5dcf806a6067, 0x0041d50c134be4c0, 0x00881ca6aec006a1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004a4417e7f32233, 0x00dc0d0312ea9385, 0x00e3d4271b8d68d7, 0x0071f54b23f70e13,
                    0x007448cf485a2bbe, 0x00fd02fd8a604f77, 0x00d3d398bf7bfd9d, 0x00ced941e5af67ee,
                ]),
            },
            // 2·256^13·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00250bbecd49c1a5, 0x0054fa64dc35068c, 0x00e97c3ec8bdb70e, 0x00a634e07310e00d,
                    0x00589a398798e6b4, 0x0016d7a24b2c11fe, 0x0096d4ea0eaabfa0, 0x00f6518aaf1b46f0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005679c9d088b4bb, 0x00278910c4118583, 0x002ca3661a7de0db, 0x00ce70a3fb309968,
                    0x0056e02b7aa06157, 0x009d516a7fd7ed1b, 0x0001c69d548242a4, 0x0022c184da0f6114,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e1d9a9bb0fd138, 0x001a8142f7af8ebb, 0x0034880863817679, 0x0039d268b417d234,
                    0x0064ce90d9c641c7, 0x00d8d3b8d9fcb003, 0x00309001a59de1e6, 0x00e18f162d050265,
                ]),
            },
            // 3·256^13·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c719818c4f366d, 0x00a86e3f5cd0eec7, 0x004ad5fdadd95ba8, 0x0037ba8f93dd5241,
                    0x0041e899eba835d2, 0x005cf57dadf4c2f6, 0x00c4f64c7e2a534c, 0x00093f7490e07a56,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005f996a49d36702, 0x004164b5e1391192, 0x009f1455e002a01d, 0x00d55fee45d8ba54,
                    0x000419b5bfb4c2e7, 0x00c75fd8e2744e33, 0x0026dadf71a01edd, 0x006290cb365916a2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b6f116844488e3, 0x00d443011276581e, 0x004a402e7dd01689, 0x00c3d8aae9188672,
                    0x00d50b9b5e9a776d, 0x00073a50ee77deaf, 0x00db86beafadbb0e, 0x00ca35a77602e7be,
                ]),
            },
            // 4·256^13·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d973bd50d7db76, 0x00c863149db7fe94, 0x004c1330a6f7e8a3, 0x00673537240f9c89,
                    0x0063c5129b6fb651, 0x00fe3369930f2f48, 0x00d23bc38f41584e, 0x0099f3b11ab06459,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0024f6c47cd6b0e7, 0x00d561e14303f5d0, 0x009e883a19f983f2, 0x00d4b61435861e82,
                    0x00818c444b1c4470, 0x00bbf78167d44123, 0x006db0bbd0178f58, 0x00937be719b027df,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007390250931ce9f, 0x007d88c71d0077ba, 0x0045a9998c077b85, 0x0026e0176b46d3f8,
                    0x003c854f8b53d572, 0x000c2eb5f85ea1c8, 0x002b8f1768546466, 0x006d7cba76102594,
                ]),
            },
            // 5·256^13·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007c5fd5730e2d87, 0x006a0d50050a0ecd, 0x007ba95ea168576c, 0x00e86050c4f55a19,
                    0x00e2bdff92228601, 0x00b936bec1466043, 0x001d16153a8137f8, 0x006becf74f370dd7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0027ac6afa9d091a, 0x009015ad69e11bec, 0x001b0ca26268ba7c, 0x007cd3c508da8b6c,
                    0x00655f47a0f47e00, 0x00eeec09875a0e36, 0x00e5154e523886df, 0x000d140ae32944b5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00cae0ea107e6294, 0x00566c821d1668f3, 0x005eaea6e7ba5c9c, 0x00ac6944fb5ac630,
                    0x0040aaa07843b93a, 0x003b6298b8622e27, 0x003bb238ad9fbf06, 0x00c639019f610c98,
                ]),
            },
            // 6·256^13·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00122cabc8b0bacb, 0x00a5bef2724fecb5, 0x00f31bb1a7394b2f, 0x00f98ba75fb8e222,
                    0x0090cc1fcb7a3255, 0x00f14bb2a0db803e, 0x00acf9a6686fb33e, 0x0095fed8e0161cf2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a4c306c6ea4927, 0x00ee2686ba8c3540, 0x00727cca7ab351d7, 0x002721a66ddaa497,
                    0x0050417da6282f95, 0x007274a94f82fcf0, 0x007a5b96b95f7b7f, 0x00e90d206baa08b8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a435360222a7e0, 0x00ac46d1a21ebbf4, 0x00ba84c2cb8130a3, 0x0095768adfbbb624,
                    0x00409f95b7e71ca6, 0x00d12711023d6193, 0x00b4361c700dcd79, 0x00b301312f8c90f2,
                ]),
            },
            // 7·256^13·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009a96488153d8ef, 0x00a47cf034f76b8d, 0x00798f664c11fa02, 0x0039dd4cbdbbfb98,
                    0x00e5f0a9edfc55e5, 0x00e3f77ec0b4e083, 0x0001f87fd50a2552, 0x003a550d5db5f4cc,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0054a55afa489b1b, 0x00efc85826458223, 0x00ddcb0ac11cdcf4, 0x0084c5b74ca540b1,
                    0x00daf7c55b056ce5, 0x000852886b1dbb00, 0x00551730e3a4873b, 0x00ef11f3f490133e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d07b76405b0660, 0x004a928d07dc97fd, 0x00af0161a29b81b9, 0x005b297f9f06aa1b,
                    0x00aab142aafe4f8b, 0x006016a9782fb771, 0x007f940dd0f12a57, 0x005c3efdeabfdd32,
                ]),
            },
            // 8·256^13·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c46e3159035a61, 0x00b18424f39c3bda, 0x00ba22396f620347, 0x0040657d963f67c5,
                    0x00115287c7be8b12, 0x00d13c5e2b99281f, 0x00f9186db9d344d7, 0x00b9e3b8dbc65226,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00df35ac0f24aed9, 0x00dc082ba7b92bc4, 0x00ac400ac282101d, 0x00eb20c08d21fef4,
                    0x0043c799c8c76bea, 0x0054c4b39bfc06c8, 0x0090d0be1b3b346b, 0x004e88c247ec385b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d19461c94ea072, 0x0031ae7cf92e4b4e, 0x001a3f4cb2818b11, 0x0086586e4215efc6,
                    0x007ea66e4c365726, 0x008b44f8f6dc0e59, 0x00dc01031b2effea, 0x0005e4e0b48b76fb,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^14·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008d97221fdaffe8, 0x001c30b27893d90e, 0x009220dd96d2fef3, 0x007241dfe563a0ac,
                    0x00c4e9e12b043b42, 0x007c49a0c5f84d75, 0x00406d42e44d6075, 0x001484c3155d3384,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003c9a6ef1202160, 0x004f659469eb71c3, 0x00c413705b6bffff, 0x0041be911f145262,
                    0x00c5d44628f21152, 0x007679bfa2bc2370, 0x009f023673761a0e, 0x00967cbaa14c9378,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0015707a2c1c6e80, 0x004c71abfbb860aa, 0x00ca3aaf49e9be75, 0x00db5b19340e0faa,
                    0x0021ef3ca43f1eee, 0x0015cb5c7f5c6734, 0x00d15e47b8c5f644, 0x00c5006afb12dfb0,
                ]),
            },
            // 2·256^14·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00997518370280fa, 0x007a6e4540214147, 0x008d2b7687e4df31, 0x0087da0891a961d8,
                    0x00078aa082cf8934, 0x00cf4c42474b3dde, 0x0002685ced203ca1, 0x00954af9ad092bc3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dc63e705666ee6, 0x00e044ffeb68b214, 0x00500cd9765c666e, 0x0076840febe11b34,
                    0x00214d1bb6a25579, 0x00b634532d1b41b4, 0x00a9837375faf2d8, 0x0035a215eb102072,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005bb71756ce76ff, 0x00ca66365e742936, 0x004340eb913ee8ea, 0x00a3ac17a1b0f170,
                    0x00768869b091943b, 0x00da6f76296403ae, 0x001f03d43eccca12, 0x009e6975e97fe476,
                ]),
            },
            // 3·256^14·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00024f7cbb07cdac, 0x00164c5f15115d46, 0x00ada30e2fc8c713, 0x007af41e6ee28c29,
                    0x006efaa79a5ad336, 0x0017c85607d79e78, 0x0031c06d7f779844, 0x00e342dbe9a13909,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0086703460a16d27, 0x00473e7b872889f0, 0x007c0ee8ccc78f20, 0x00b7951309b0c4ad,
                    0x008c639abb2d4400, 0x00b3e57f84321a74, 0x00ec6fa5737b3c16, 0x00609de4cad9c33c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bca55a8f8e8f2c, 0x00940a422ffdc1ef, 0x00e6305ca05015e6, 0x006749046e9aa0de,
                    0x008cbc4afe1ec996, 0x0054e6263427e704, 0x006facef11561d50, 0x00f6fe73299a2c60,
                ]),
            },
            // 4·256^14·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00153d13588cef7f, 0x006687d0941a8d99, 0x001f928977520433, 0x0048377b51ad1ef1,
                    0x00f673258cb98ff8, 0x000767c617772df0, 0x00d6e7b6335fe4f2, 0x00181474150c70b4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003af813a83fd683, 0x0025ca7993b6261c, 0x00907014beae1ab4, 0x006ea10f9f052ce3,
                    0x00909380d2a4bb11, 0x006f70b6216de31e, 0x00832af09a2e491d, 0x00fb66546e9fbfdd,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0079f8df546861fc, 0x00e7080e3f9613ed, 0x00f1c683fcfc744d, 0x003574b7f7e6c136,
                    0x007c285294068b4a, 0x00b6351082babddb, 0x00b759e932fd36f5, 0x008d88cedeaffa31,
                ]),
            },
            // 5·256^14·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0007916a49377638, 0x000f5745e2e1e91e, 0x00170e93f0ed16de, 0x0059f5510d18353c,
                    0x00b78f3cc6c0a010, 0x00fa24305bc46826, 0x0001ec2489f97571, 0x0062ca1a45054b15,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b49350b8713f8a, 0x006a25de1f896891, 0x003f555bd42f29ca, 0x00ea0bbb957835b9,
                    0x000f274215661ac3, 0x000f2a0d09ffdc9c, 0x0033a6c8d3c15190, 0x001e3cdc22391789,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d6c4a0d128df02, 0x00aa678676c234f8, 0x007fbe277cb6e93b, 0x0058171f373a46ba,
                    0x00640a32aa16c47f, 0x0052c04acd6a48cd, 0x005bd0d0652056fc, 0x000eaf807b744ffc,
                ]),
            },
            // 6·256^14·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000ac9e406c9aa3a, 0x00e7009ebd9cca15, 0x008e77dd1495c217, 0x008a629556ee2e4a,
                    0x005c25127496c819, 0x0082c9748186c446, 0x0082f097e7fb304c, 0x0075313a4ae89049,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00fa4d60674bae06, 0x006f5ea079822066, 0x00b1efe83342e780, 0x007d7d6416c78f6c,
                    0x009984d200e76ee0, 0x004138ace49a739f, 0x007edb4b632aa31b, 0x00590fdd43104c12,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002ac81c23bdcdd7, 0x007ce7d8e54334e6, 0x00c07b931c6ba54e, 0x00c4ecf958eb4354,
                    0x000b974d554a7864, 0x00aa390f4778b710, 0x003214686fc612d2, 0x006ed0337d5f8fbe,
                ]),
            },
            // 7·256^14·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0027eba9f29f706e, 0x00e6308cd734e673, 0x00775a526ed6002f, 0x0086569ccc4c1721,
                    0x006ce080ec03453a, 0x00187f8bb9502f73, 0x00b912510bd89495, 0x003bda5bf66d3bb2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0083ef20ee8bf111, 0x006b1e7005ed45a5, 0x00c228a77c181f80, 0x00149feed5c538e0,
                    0x007e2211b6ac5b1d, 0x00211c8392306e1e, 0x00ba069bf2b0bd32, 0x00164899991bd92e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0055591a5a573c2e, 0x00901c1b1546ef40, 0x00de38143b031cd1, 0x004676ae8e4ebbd4,
                    0x000b95006bda3eb1, 0x00757ec8b564d255, 0x005d99fe43a09075, 0x00b0b5d71e99f404,
                ]),
            },
            // 8·256^14·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00529938afde0bdb, 0x001c66faa997d7de, 0x002e749b9139b2d2, 0x00819613e847a171,
                    0x0038b164c1a0abe1, 0x00520e783f53d0a2, 0x00636df9d767fde2, 0x00a4fcdf1f0306b4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000b013102973713, 0x001deb143c2e3b25, 0x002cb90c8342680e, 0x0017870699ab1404,
                    0x0079a8bde8112f6a, 0x00eb23b9beab8f70, 0x00476f860bed2a13, 0x0068b5226061293e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00377275e22082bf, 0x00dd2ae94d060e15, 0x0088113d68a03715, 0x003ef25834086f7d,
                    0x00d2b5352b62018f, 0x00f337227b9e45eb, 0x001e9723ee686d16, 0x003fb07a8de13cba,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^15·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0001cb298f5e55c3, 0x002d8372cf266120, 0x0022e03b99d055cc, 0x008fe43b40779223,
                    0x008ec0ecd6310437, 0x0018affbb0993932, 0x00e2e89998bc1f7f, 0x002536decc1d38fb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003c92f25edcdcb4, 0x00e86bfacf20f892, 0x001d0eb092b7fb84, 0x00778175c3f378c0,
                    0x00281c66d6da8e0e, 0x00123f1197a18a9c, 0x00254854c42ac35f, 0x00a3b176bbdf4aba,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0032496c941c34eb, 0x00795a3312b33369, 0x00a1e2d6bd91f7c2, 0x00e4c2c4324d6be3,
                    0x00037502cebfcdb8, 0x00b2ce0433ec5ef4, 0x0006a541dba94b44, 0x00d25da7f8f5c6e4,
                ]),
            },
            // 2·256^15·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ea47d429240b29, 0x00084f8183e38994, 0x00ec01f7069606a8, 0x002bc407ce4296ba,
                    0x0042ef7a82ff1c63, 0x006e9bbc7ae18578, 0x0045b97acb6d03f4, 0x001d8f3768fa77f7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a6757c7bb744fb, 0x006f8fbc2b31b68f, 0x0007ecbaaebdd2e3, 0x00fb137b8836928e,
                    0x00b0f1e9e4520116, 0x00f750f497916ec4, 0x00e29be69b14be5d, 0x00242dd0c25b0671,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009f443b8801ff8a, 0x00890cddf07dd386, 0x007d0fc231086967, 0x00f9175f79f00c26,
                    0x00c1ad0077acf34c, 0x00bd6b070b5cf369, 0x000583dde653fbfa, 0x00fc16f3ac0d1eb7,
                ]),
            },
            // 3·256^15·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00cfbbb2875fa94c, 0x00bc7565a65b7446, 0x004423b322c24dd8, 0x00662ccbdf2ed2f6,
                    0x0075548028db409a, 0x00e9beeba3975637, 0x008c43b06e934d01, 0x00c5f860b2b9fea0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008dd77a250bf507, 0x00b690e39c9698b6, 0x00e8b4be1fc32f35, 0x006409a5eac03cf1,
                    0x0013574d9f2e46d5, 0x001e7cad7db26d4f, 0x00dc0eb58c66ec1a, 0x00d9141ec3909b29,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00fda9f7ab198cb8, 0x0036655f996d3907, 0x00a28478e9110406, 0x0027000aedb7232f,
                    0x00acc98890075cb9, 0x003b3e839d7659e7, 0x008ed3d3d65fb1ba, 0x007382cd14f7745c,
                ]),
            },
            // 4·256^15·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003ea783db8c8d92, 0x00db77993bfe2085, 0x0031fbd60450fb70, 0x0092513f76f8832f,
                    0x00903abafc015404, 0x000075d1f1d09fc7, 0x00e643901f56048a, 0x004774bd75149b4c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001990727b79a565, 0x009b11ed179d74fc, 0x007033fe6af96590, 0x004271ac40f02534,
                    0x00ddcc044892abeb, 0x00ef54bda545c474, 0x00c9e543a2479071, 0x00edd7d2653068f0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0039320fafb5ec5d, 0x0024f0820cd83d96, 0x0046254589372e0a, 0x00217d30a86564e3,
                    0x00fe32beb9a91e68, 0x007a905153a6d86d, 0x005864763ee063c7, 0x0023ff8b11399b63,
                ]),
            },
            // 5·256^15·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003f79db441b79ab, 0x00eb5587f7a720c4, 0x0025ee264b74c631, 0x0033e2ce8f4ac02f,
                    0x0032c7bd8ca18e62, 0x007a82139ab9f7f5, 0x0091f9a5b4b62445, 0x00b4a458378f1be4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0000f41ca5f659a1, 0x00e29b33360ca9d8, 0x007cb7c10c5caed6, 0x007221a96cce9b76,
                    0x005a9e68b594f949, 0x008652ae333f0a8c, 0x003c6136e13e819b, 0x0080d524ae42131c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00fc09bc32bdabc5, 0x00b2c4e7b29221ca, 0x009a78a85df4f452, 0x008d343144c886d4,
                    0x00cbaa8354901893, 0x000120e326e81da7, 0x007a3df648d04975, 0x00fbc347f6e4ab5e,
                ]),
            },
            // 6·256^15·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00420c89977a6bc5, 0x00c234a56f44c6e8, 0x00616864f55bcbfe, 0x00678993f9fc711a,
                    0x00ae1a6606feed41, 0x002e28fd759d3d6e, 0x002f4ec7a30c626c, 0x00efa49bc3a720b6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004a76eab4be411f, 0x009abdf4b2e5649f, 0x00e012826892f53a, 0x007a12df3293fad0,
                    0x003fd4543af569c6, 0x00d5b840de5f8233, 0x00b66a21c8021631, 0x0047ec06196150be,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d38b3cab117d55, 0x002a98a401a6443a, 0x005919ef2476ea2c, 0x000c3361f6096c59,
                    0x003c02a41654098c, 0x0014f38ea77485d3, 0x00d34db213d386e7, 0x00728c76ccd22a98,
                ]),
            },
            // 7·256^15·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001775bca8a8801d, 0x000a87694185220d, 0x0039ed120a77011e, 0x00c628b8f8df6e10,
                    0x00939770f1714da7, 0x00daa91144bd35ed, 0x003f377171f98779, 0x00fc3d848c3d76cc,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008dd4adf8436067, 0x00fcf3d4980fcc8e, 0x0034c90df24d5228, 0x000f19f85158f25b,
                    0x00bbf3484024a8fa, 0x00ef632ba906d49c, 0x0040767ee1f8f298, 0x007f0cce1409aa2f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0047eebe9ea325b8, 0x00831a35ee606fa2, 0x001714539bc3f3ed, 0x0005859b5ae3ea4e,
                    0x0098d3371cd2fa4b, 0x004226a5df4f599d, 0x00e77802e7c364d7, 0x00f6053be9220075,
                ]),
            },
            // 8·256^15·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000217d9ff60d475, 0x003fcee52d6947bc, 0x006cf06081ee0724, 0x00c6360a287315fb,
                    0x00e82b78fb5d85d1, 0x00883923a39eefff, 0x00e8c73d8e7e980a, 0x00574180463882c1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000c560fe162149e, 0x000069e2fe55826b, 0x0044e542ee220a80, 0x0053b19be722f420,
                    0x00e6b23f45885cba, 0x004230a5f4a9182f, 0x00d350c7bb301a67, 0x0003f5d0848d184c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0048df56b123c328, 0x0035865fb8eeb0a9, 0x00f03bc76e4e09d5, 0x0002f83587f097d9,
                    0x0080c7622febddef, 0x00f56280c10cb0a2, 0x00e5b56b59f90732, 0x00176053bc8d4629,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^16·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005e5a0de699f535, 0x001a49a560dfe619, 0x008f8f7b392c0cb5, 0x00efe1b8e29b03bf,
                    0x004fce6fb4375b82, 0x00a4b7d3ba583eaf, 0x00cf7be6f406e97b, 0x00da283185c29b12,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000304fecdc21bea, 0x00510e62a862d46e, 0x008c70b2c96de677, 0x006add6cac2a7c61,
                    0x00f6519ecdd6669f, 0x005b224854fd736c, 0x004b7197ad36c9c5, 0x00758fcb6f0d0d3c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d963041e39c11d, 0x0020983660c55063, 0x004ecb707db2e2ec, 0x00e5990b84d0411f,
                    0x006057809d7ad446, 0x00afefe94c7f4979, 0x0043993aa3301884, 0x00b1dab93dfa24f4,
                ]),
            },
            // 2·256^16·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00262b71eee33533, 0x008da2c96c11c2b2, 0x00585ebde27928f8, 0x00a5b0cf15e97456,
                    0x009ab8702327e3df, 0x00f6e3e9b74f6e98, 0x0048208e3f29d668, 0x00f44d4696eee6cb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00df3ce5c60bf92e, 0x000c93d8a4a439b2, 0x00be825f7b4af407, 0x007350f24ba4b8ed,
                    0x000e835f57f75093, 0x002446d01b9a10cf, 0x00dd3c152cd010ec, 0x00bf67caa656c8f1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001d33badf9245f4, 0x003dc8192960393e, 0x0003db955ecba810, 0x004d8d0852d435fa,
                    0x00ed9339d37be93e, 0x004f0407b308ae72, 0x00b201d14b94bd84, 0x00be56a9eecedf6b,
                ]),
            },
            // 3·256^16·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b1427c350d52ec, 0x00dd065f63bfe1a5, 0x00cf7e498ebc7db3, 0x00e29a53959c5c7f,
                    0x00332549309b0947, 0x004c5d6e303b9ce4, 0x008a498ee2ba38f6, 0x00b3658880ea63f4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00aaccee7684da09, 0x00100d6ab3bf55de, 0x002850a0b2b5aada, 0x00fe6cf895fa4167,
                    0x000392d27514fbe4, 0x00c0fa5483b8df0c, 0x00bb42eea1cf3989, 0x00a9f01ec2cd6cd6,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0049daefdc8876c9, 0x009389f99c3946f6, 0x00cfb1504fca59aa, 0x00193f29d94e77ef,
                    0x0045c4d1ac4bd39f, 0x00a0ae637a04613c, 0x004fef8323044440, 0x00f0a79c6f7ae64e,
                ]),
            },
            // 4·256^16·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001c28d796395cd3, 0x0041d27ac522c642, 0x0092937fc975f1fd, 0x008559cb7467ec4d,
                    0x00cb84761f914853, 0x0042768b70b18d20, 0x00e9777564b755df, 0x0028451b0cf4b95e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0062afc35728b4d6, 0x00d47b38c044085b, 0x00cd7ebf9f28514d, 0x009d2b4ae5e1f836,
                    0x00d8f1949a91966d, 0x00557ed4c748474a, 0x00f1e3c3d5cc7f35, 0x0029fc7c1825fdee,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e36b573d183155, 0x00f58339817b30c0, 0x0095d5802e3caa1c, 0x00e4fffd619a6fd0,
                    0x00bf8f34b75a307d, 0x00d9d2d3f757faa4, 0x005400bdd6bf6f6f, 0x00652a6a261c7e1a,
                ]),
            },
            // 5·256^16·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00cb5c294db2da8a, 0x000eb1b77f7a88d1, 0x0089bc09aa8b5ffa, 0x00a97fe6d292d609,
                    0x00d5eadc82ce3327, 0x00f44b782cede941, 0x0048ce3baaf644c9, 0x002ae92f61394aef,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006c831b6064450d, 0x0043aa59246a80cf, 0x0004a72a2c43e038, 0x009a44a90e295b1d,
                    0x00cc28d76056a062, 0x00968c3fe407542d, 0x004faf4a1da944cf, 0x00d18ae43349fe87,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00403bd4fe727528, 0x00b0f64f99a287be, 0x00c8dcd91c36af21, 0x00affa00816f58ac,
                    0x000a5581d54256d8, 0x0020c9b40a3f85de, 0x0056dfdeee1c6a23, 0x00b47af0a15f385c,
                ]),
            },
            // 6·256^16·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004abd481fe7eb27, 0x004893a41bc081cc, 0x00691b5378cbfca9, 0x00ad0094aac853b0,
                    0x004afe8f575aab5f, 0x00530d64ceb92f2c, 0x00d0e577446c54d4, 0x0023d061ecbd8cc7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c7265795e6338b, 0x00b5a0099940ce2b, 0x00857deb9c3cab1a, 0x0023c803fb802240,
                    0x00c7312ebe7d14f6, 0x00549e4778811d62, 0x00ac9ec42512fe26, 0x00e06273ca0e03f4,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009a8d326e053771, 0x0091c80ad6c16b55, 0x0057c201fde5f8ee, 0x0017d422bff39ddd,
                    0x009baa292a993b59, 0x0048216f54e690cf, 0x000b79aa1f8bc722, 0x001e1cd403d5f1c7,
                ]),
            },
            // 7·256^16·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0068c397be468885, 0x001f815b581dfc6a, 0x00ee8647ec6541e0, 0x00ad3d21740db552,
                    0x00c852d3ed0f2b46, 0x005fc008c734d8c3, 0x00a4197852b26987, 0x000d5ae084f7e28a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006db7c0729ea41f, 0x0036edacaa2ad50f, 0x00bb2d6b4f722ff9, 0x00742fa9e8bc1d61,
                    0x00ebfc2d37a1a079, 0x00363e9cfb7ca55d, 0x001e891b1753fc33, 0x0090f77ee36ac587,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0074e8d17cdf0d19, 0x009791a7a607aeb3, 0x008b74218322fc39, 0x0009690a76e9d7d9,
                    0x00b7347e01aa4a6a, 0x00d924ad2121e8e2, 0x0077a5c204a7ec64, 0x00f087cae49d73ba,
                ]),
            },
            // 8·256^16·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d636bf7c0ed967, 0x00a7576d2870a95a, 0x001fe0120d18d9c0, 0x00436947e65a38b1,
                    0x0080c52a12ba9a86, 0x00a46ab758640d67, 0x00a6c73a639ccc55, 0x00534d68880d0472,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009f7610d84b05d3, 0x00d9f59984045da4, 0x00668920a4bc85be, 0x00a0ccf20014ac97,
                    0x00aeaae54ff99845, 0x0075574761762a32, 0x00d1ea856232a735, 0x00cb7de0d1e8e8b2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a1ab6eed506d0d, 0x00a40e73f21b975c, 0x003e4e5e7a22e581, 0x0092bfb5bd522e35,
                    0x007d89463099fde7, 0x0098ba0646fcd42e, 0x00af44cdea229964, 0x007e996664d028b4,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^17·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004096586c6b380b, 0x00cf6cd9d0ea2893, 0x009d8f4ffb59a731, 0x0085b3de2a7a636b,
                    0x0048ae663fd673c3, 0x00e881d5cf57c128, 0x0087025b85b10c2d, 0x000511e06999ccc8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00df12213c43584c, 0x0095966015c4d751, 0x00759b5edfe43252, 0x000206ad661dc0be,
                    0x006fe3e7a297b151, 0x0062f5ac12b57fa2, 0x00df2b74bd557d6a, 0x00a48a7be0ed6e20,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00cc26bd19971775, 0x0099dc2480271fc1, 0x00c316f2f8806ad9, 0x00a7394dd047e0f3,
                    0x00c59e1f21319767, 0x0033937bd39765cb, 0x003dffb105ce81b0, 0x00f1c54b2bcbd017,
                ]),
            },
            // 2·256^17·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a57163462f239e, 0x00272e9af5ca14bb, 0x006e4c01274b5d0c, 0x0059d16a297888b7,
                    0x00be1135dac9a820, 0x004c1c7ec4e0ec11, 0x0066b22683644695, 0x0091ce4760ee2b47,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0093d88ac062362f, 0x00793e0258c4c934, 0x000e6ce175304a4f, 0x006b70294267b214,
                    0x008b69876e173a00, 0x006b3958af0c8481, 0x005bae21b3973527, 0x00ddc803f550f88c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001902169e16b11a, 0x0061d8b8659f94a3, 0x00637f2983be82b4, 0x00aba7798da264cb,
                    0x0093651af126b60c, 0x00a48cba81624af6, 0x00a2cbac934f638e, 0x001e9f9df6543a09,
                ]),
            },
            // 3·256^17·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00286d85cd6cf177, 0x00f17a64914e13c6, 0x00a4e7671ddf9cec, 0x00934ea37b972864,
                    0x0078cb65da86d0de, 0x000b68ed0a81a776, 0x004dd302eb20e969, 0x00e936d21a5f9499,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008d814ab259dd9e, 0x00cb3831bef9aaaa, 0x00824c903a900106, 0x00666e6a550f5fa5,
                    0x002d071e547740a1, 0x006944de908eadd4, 0x00a35dd11d7df1d9, 0x004027150780cac7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c622abdd391721, 0x00c95381e2de3de9, 0x009350681e6e6d0e, 0x00d1b8b8db6c92c9,
                    0x00670e7173ba641a, 0x0080ed9ab7843523, 0x0050dfe040e3bfbb, 0x004dde0296525444,
                ]),
            },
            // 4·256^17·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006168ac0eda50d6, 0x00b07ca60911b5bf, 0x0090696e39bea95b, 0x00212117d0ce1112,
                    0x0076240da424d46d, 0x002c91ff9ee6d7f6, 0x004ab8140272b477, 0x00af6ff396bd12fc,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0089e9dcc7592f60, 0x00671aab41dbb573, 0x00e1c39b80a120bc, 0x0074943b0d3c1de1,
                    0x004a4688a6955227, 0x00b2ae1085dc0a59, 0x0095f0828d74689b, 0x00dcaf08f30925fd,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009f7757c29c3437, 0x004d32ae7ed55102, 0x008f0af9330c927f, 0x005259469d2be5be,
                    0x00571b8cd426b211, 0x00c3dd8e762a0dcb, 0x00525c4cb1f26814, 0x00cffc98d20a7a13,
                ]),
            },
            // 5·256^17·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00553364541cedb5, 0x005c393c7683608a, 0x0061de3d757c9e57, 0x002c32cdc6cd83bb,
                    0x00cb59d9bf1ccabe, 0x0074ed70e1037b74, 0x0058c1f3e6104aa3, 0x0092877ec86ca379,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008c7e71aeb51092, 0x000e93306ea6b515, 0x0040ae557c3f6aa6, 0x009a9f427504ab20,
                    0x00dfadcf794250fc, 0x00bf56e53d5af360, 0x00eb650e997c62d9, 0x002bd46c8d8856c8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0094d2000fd14b8b, 0x00acf66ed66aeaf0, 0x007aeb2bb73f4462, 0x0095de0d85ef2600,
                    0x007ea01e1af7040a, 0x0008eebefab9a18b, 0x008be6a96c88f95e, 0x00e9dfecba2b11a2,
                ]),
            },
            // 6·256^17·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d60daea100e1ec, 0x001e8b5bbf039d4f, 0x00990a8e8b992b5f, 0x00790ea16a131788,
                    0x00846295b9acbb49, 0x00b9d8b0e223928d, 0x00775bd931946efe, 0x005e9bcd09e208ed,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008f998c27b4331a, 0x001144b431a35e13, 0x008476ff6faeb559, 0x00272be7817c1230,
                    0x00e17b5cdec8f49f, 0x005d126ea06fa24d, 0x00a1e5bda1cd5cbc, 0x00d7b9a73fdaa3d5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d65c5b0d137c1a, 0x00a98e32c50bb8af, 0x00638fd9cf13fda4, 0x00c768c5efa5122a,
                    0x0017e80d84713be5, 0x0088da4ffcd7e835, 0x007a60c43722a6dc, 0x000d334690380f95,
                ]),
            },
            // 7·256^17·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00722e00f9017e64, 0x00325b089ab44ac3, 0x0005748e3dce8029, 0x00e14982d85c9a63,
                    0x00eddf30b95d087d, 0x00060502a0dcbfdd, 0x00aa19efd885a126, 0x001ef0e03b12337f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ef38b6094f8e11, 0x007b7b060f0e29cd, 0x00a01809232cafda, 0x001d5d2eae7b100c,
                    0x0027f6da14e09309, 0x001af2e534097cd7, 0x003107ff5a2e7631, 0x000dd0ea6745c43e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004ffff736e039a2, 0x00136a944a0a883b, 0x00f14c910454bcbf, 0x0078edc521a3fc61,
                    0x000ef9e04ad7f83b, 0x002e1f1a3214455b, 0x0047732b2e8fb707, 0x00fd14fd99728fbf,
                ]),
            },
            // 8·256^17·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008107ff5686a238, 0x003c9ab7cb2a9c93, 0x00f82a515b9907ca, 0x003cca7c26ffb3ee,
                    0x004aba3314bba38d, 0x00eb36489480dbd0, 0x00fce2403a61ca70, 0x00efb10477adf92b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ca3c412b957b8a, 0x00780a84b972c93e, 0x0011bbbdf5020c97, 0x00edb9e4ef38f0d8,
                    0x0006128cd121b648, 0x0038dff8aac1baca, 0x00a1bbe09c3f5bc9, 0x00daef7363c63b7f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00f965fe087026fa, 0x00224edae59a22e5, 0x00278e281341c7b1, 0x00991e67bfec856a,
                    0x00e00001d67ae7d5, 0x0011d277320cc45d, 0x00c726bbbfddc634, 0x0087c1187becdbf7,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^18·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003b0fe3f9d4dfd3, 0x00e2f0a837303339, 0x0033b4ed7c9f2d3c, 0x00839eb2c7550416,
                    0x0012ec522132f9fb, 0x00a970b0837cae3b, 0x00dcfd67e592806d, 0x0047a0149dfecddc,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f749152e8e5e0a, 0x0017c40eb7a1d90c, 0x00d868aef5edbdba, 0x0087789308b9107b,
                    0x006185a1712a6107, 0x00cd7e201e2060b1, 0x00257443784fe212, 0x001155f53e37bc2f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004fda88b24b652b, 0x00fddcd63c1b69c8, 0x00e6dbae64aa2443, 0x000c01083a5a327a,
                    0x0014aa493c2a7c1b, 0x00984bc8d50b023d, 0x004074caedcdf77f, 0x0017e81bb72d9b5e,
                ]),
            },
            // 2·256^18·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00460f94043bcd1d, 0x00e2e3fa45e7de3c, 0x00ecbdde4a634295, 0x0097b3739b6fc21e,
                    0x0037f165b11d9966, 0x0033109ffea23bc3, 0x005a8d36c0eedd24, 0x000cd7b67a5528b6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e9424269ab832b, 0x00894516e3a3215d, 0x00f45967cea234e4, 0x00690520ff239106,
                    0x00fb41023dc532ed, 0x004ff6be6190ab04, 0x00f83a99e67b9d30, 0x007e0cfb22331a2d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00494ca146081ebd, 0x0041a7690cb4b73b, 0x0086c2b15c573115, 0x007a90016f958806,
                    0x007137b6e9cd4ba6, 0x0070cd74c01ab1ac, 0x0098ac7e11403c43, 0x00908bbde957c7d5,
                ]),
            },
            // 3·256^18·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0039b0f6933b009e, 0x00458a5c3d94a9e0, 0x009563bff90f070c, 0x008cb45f43e863d1,
                    0x00f20d5737f1b237, 0x00c1f1518b67e535, 0x0032f80922cc3885, 0x00c59e0e0dddbc1e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00136fa9b7ecbbd5, 0x00fe49eba041aff5, 0x00b539b63dc03a15, 0x00e7d143108153da,
                    0x00091820a1c7f492, 0x0085c4d96c353d38, 0x007d0210cb3ad0d3, 0x005181c7ed4bc8a2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001811c75f654e50, 0x0053b01a0aa35552, 0x00e7a73fda53b3c0, 0x00cf56116ec4f2ef,
                    0x00710c0317e42e19, 0x00d280e167103666, 0x00af957c5a11a49f, 0x0098fd35eb4e54fd,
                ]),
            },
            // 4·256^18·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005f45a377fee2db, 0x00d7166104a2d75b, 0x00c23304198b85c6, 0x000e2f92a6c6f7ae,
                    0x006a78ff8258c81c, 0x00c5ce76d2f10104, 0x0014a8bb24e5990d, 0x00b6f0aa8cacffe9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00093374211b061e, 0x00c9eb4cebcc3752, 0x00585ac16447b39c, 0x0092224de134d07a,
                    0x0064d7a76b6dd9a2, 0x0081b3c78395e298, 0x0005c9c731a5db53, 0x00ffd965ac51505e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e83de25675e7bb, 0x00a2b8ee8ffbb37b, 0x003520cb398760f3, 0x004b583b3ad14557,
                    0x004148c38280ebdf, 0x00461ecefe4c9f35, 0x006e475fc7e4fdc5, 0x00ffd26281267fce,
                ]),
            },
            // 5·256^18·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00172e998bf9b7de, 0x00248d0a45cb72a0, 0x00e50c61ab9f72d2, 0x005cec7cb537f82f,
                    0x00caf72c19daeb68, 0x00d0718fa30e21c0, 0x003c7d0c8132caf1, 0x00d4d8c6aa720464,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00494d9a34c41fff, 0x005e96460e5c23b5, 0x00ee7913e25ab85a, 0x00df7d58e19191b2,
                    0x00b2bd39a5c74d80, 0x00656fe4fd640712, 0x002ffe6cfdc327ff, 0x0013139ad302418f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002195f7b7a92e8a, 0x00abda7a047430a0, 0x002daccbf290318c, 0x005ccb86f0757b8d,
                    0x005875dcb6524ab2, 0x00051adf52af5dcf, 0x00895bfcf0de1033, 0x003db783e7e87193,
                ]),
            },
            // 6·256^18·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003766a2af21d4e2, 0x00ea17a0979c776b, 0x0061a9bd71cc35e9, 0x008810f848c2d556,
                    0x00b99c3627657c58, 0x0052741a08cf7a60, 0x00566ebce370db75, 0x00222e54b03a2c50,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005db6bd743d85c5, 0x0015f74fcbd62297, 0x00d50f83980db75a, 0x0090d99ff4fa0514,
                    0x00cb8ba93edbb1d0, 0x00e6e70449e8f481, 0x00db7f19a51b01b2, 0x007a75328f0dc52e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005b72ebbd77085f, 0x00f1d96a8307e952, 0x0047689fec4e70a9, 0x00d91c245f47ad3d,
                    0x0018ad7572f8a638, 0x00b47a1572943a4a, 0x00302d98d68a6bc3, 0x0036e841968ef411,
                ]),
            },
            // 7·256^18·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0089310bc70b9f6a, 0x00192d497c72cec3, 0x00192b748844e740, 0x00fe4f94608b6c19,
                    0x007d0491ee92472f, 0x00724410b8be67ca, 0x003cbf16d7f2ff7b, 0x00df6f66c5deab7d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0016b2e8ffe0424a, 0x00668ee995dee74d, 0x00a45c9bd5b357bb, 0x006aa3bdbb854d74,
                    0x0091636d813f14cc, 0x00a0e5345c42253b, 0x00ae46e567346d22, 0x0040f34c24bde9e0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000aab9f81ddbc9a, 0x00d49ddfb50ccee6, 0x00e4e46f69d4eaf0, 0x006ec2fa63fb38cb,
                    0x0052d8d1ba7f2d0c, 0x006412fceaa8a008, 0x00f8155d47826893, 0x0058c2d760b932f6,
                ]),
            },
            // 8·256^18·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0045613eafd23973, 0x006f5373b8e16899, 0x00ba6341099f8fbb, 0x009c2619b7e15008,
                    0x00b588199996ac7e, 0x00a292266f584508, 0x0082270591a898a3, 0x00f6e613ad2baad7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003162f0de4eeed0, 0x00a4daaa1f1e3f62, 0x00abe98c8bf2428d, 0x00e5901abf8fb4b1,
                    0x005bbff40e5684d5, 0x0059ea25261d32d7, 0x0027e45e4878dfc7, 0x00defe8415c0eb90,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00da62a0fa593ad3, 0x008e8a6eb4840d3b, 0x009cdda5c7ae51ea, 0x00adb057ad00c9ef,
                    0x005d20c1b67c3fe3, 0x007c79973c7f6b81, 0x007ce2a31120a76b, 0x00fab0cbdd3f1649,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^19·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f6917980ead4a2, 0x0085f1b6f0e313c0, 0x005573404cee3cd2, 0x002af9611011b449,
                    0x00a57e00b6df8001, 0x00e2b661f0a40345, 0x00fa27037d7e1534, 0x001617782ff5b670,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00224c86c2c1a9f2, 0x008e29ea29b402b9, 0x003c4d0379ce82f5, 0x00cafce1390111fd,
                    0x0084df174c2b1107, 0x0039276dd75a6804, 0x00c88ad73dfc3e28, 0x007bf7e7fe167637,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0009c4e2ae3ee97b, 0x00343f00f910089d, 0x00511cc0e95006e0, 0x00449652cf62c60d,
                    0x003e6d11ee6d0cd0, 0x00be7a9eb7e87319, 0x00a7e49dece227c0, 0x003ff3c71d887372,
                ]),
            },
            // 2·256^19·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b02539289e1084, 0x0056508f0d5712e9, 0x00e553c77c91aaa0, 0x00f7ac3ac516c786,
                    0x00fed0ab851606d1, 0x0028b016e5e9cb2a, 0x005c4beb4852d2ea, 0x005e171a5d829143,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004f9a2a4013e128, 0x0086c8afddd17552, 0x008b4e255231826a, 0x009e8568cf8dc244,
                    0x00932cd3990903b7, 0x00e94bc0c9164755, 0x007b7567def8a188, 0x007b6cebc35244c8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000dbb600c2b0602, 0x005a79ee026ef11f, 0x00f45a725207f86d, 0x00d0cbc088517a2a,
                    0x00c1288e0fd996d3, 0x008ac217a24b6e6a, 0x0072312744e32f29, 0x00a2f98406ed1060,
                ]),
            },
            // 3·256^19·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ebeeac91122426, 0x00181530d858f293, 0x000c81c7aa79155f, 0x0017bdbc202d6937,
                    0x009c032082b5069a, 0x00381b9e8c4a6d28, 0x005a12c1c70ea16b, 0x008d4eb973c83a4d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007cb41ce599b362, 0x00d23237cbdfe000, 0x007d70c556c26914, 0x00416129dbe1c89f,
                    0x00a326bfd8fd8ef7, 0x0071eac043b86a51, 0x0019fae75dc13447, 0x00dd8252bc68b994,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00986ed5beb91ff1, 0x00178eb09ee8a693, 0x00bc2ae415a7fa00, 0x00b03ce4f577762b,
                    0x0099d256c252707f, 0x00edc4de1dfec090, 0x007c761db6f36bf1, 0x0077b5bfafb2c44c,
                ]),
            },
            // 4·256^19·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0065d52c39680f60, 0x00bc90c57e0ab860, 0x0010ce8a4ce045d5, 0x00c735def4a853f5,
                    0x0038ee444b27b0ea, 0x009f629fbecd709a, 0x0059fd4edd4a0f60, 0x00a7558044b6e78c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002a366775a879c3, 0x006c366f35922d44, 0x003d0f8bc8540eaf, 0x00891f0bce179f8f,
                    0x0024c13bb58901bb, 0x00cd67aaf36ab9b6, 0x005e96a00486c742, 0x008d61db1f6b9a4f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000aad6c41ed7c8c, 0x00030004a056c8ea, 0x0098f8200652cb4c, 0x004e0dfde4f754e7,
                    0x00fd59960b2eb374, 0x0089bc5beb3044fc, 0x009ad40549637f0c, 0x00d5f5ce1a33816e,
                ]),
            },
            // 5·256^19·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c06c2fb82b76ec, 0x00c2b54d7f617fad, 0x00358c45ff574c88, 0x002a0c5a351df06c,
                    0x0048d9a5d8357112, 0x00b831ed8ddf545e, 0x00a22a3735d01494, 0x00b6201b7e5dc816,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f7cf0ba9a213fe, 0x00ab5cb72a4897e0, 0x00a07319cc0942a5, 0x007acded59e3aa18,
                    0x0083a7c43869473b, 0x00fda1633035bbdc, 0x0057a4742b4673c8, 0x00831f5346ad32e0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0089fc3c28c943d8, 0x009cca5653430904, 0x0089ba6e4a3163b4, 0x009e7fd4dc9c8e65,
                    0x00d227137802471c, 0x004c698ddf4aaeb0, 0x0073dad92615ce6e, 0x005f618542ed6657,
                ]),
            },
            // 6·256^19·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00049b95a2e809ca, 0x000fc6e991df6670, 0x0014e5c5f22c85f3, 0x00483e00651443ef,
                    0x002b9189f4b77d81, 0x0048ac81cb7816ae, 0x001ba9e89373a442, 0x003401bcf00b3aaa,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003316323db50013, 0x00677a4e566f764c, 0x00cf53a735c3822c, 0x00f10b8671e4acc4,
                    0x002dadf25102698a, 0x00070944882083eb, 0x008c598f753efccf, 0x000e3996d4eb66d1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d4f440b6bff65c, 0x0000898a62648200, 0x0008711121fafcf9, 0x00520528e203bd66,
                    0x00832ba6e38edab4, 0x005f056a9008fe34, 0x007c7670e9620724, 0x0058e9dff85af980,
                ]),
            },
            // 7·256^19·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c32feef93045b7, 0x00004c7019ac417b, 0x004b61f13477766b, 0x002a1d2d7b37548c,
                    0x006c6578c6b25d4a, 0x007dd6b4037523b6, 0x00de3ddb94f88b79, 0x00e95bab8b36d3bf,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ea9d37d4d365df, 0x001523f84f135ad8, 0x0082c374fac34513, 0x00094c7b0e803670,
                    0x00064628ebacaf0e, 0x0021d7b7c42b25e3, 0x0055bf1e34c2809c, 0x00ef676b5814c39d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001611d53f7654c5, 0x008d3fefa47504c3, 0x00b786acd982a939, 0x00dca1bd097b43a5,
                    0x00061e29c557fff9, 0x00eb85d59e13debb, 0x00fb08b9d575dc12, 0x006e8b4ce6a1196b,
                ]),
            },
            // 8·256^19·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0015afd036442ed9, 0x00a4c9650a2c69f7, 0x001980a8c2b9750b, 0x00cf5f4b202b8cc8,
                    0x0083b2b3a037fe52, 0x00410aca89eb967a, 0x0074a87ea8520068, 0x0060050e69a65201,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005ccbb793e5b7b1, 0x000eccf0e512db99, 0x00f75aded21066b5, 0x00f4714728f7cba9,
                    0x00dc652cd748feb9, 0x0063bbb6e91076ff, 0x0050950441ef3176, 0x0061cd38888a06b3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b27349213bb187, 0x0099105456fb4954, 0x009347eb52b78a1d, 0x006754bdce032343,
                    0x00dafa1c4be99b19, 0x0061e9120cfc4e5b, 0x009bf71ea280f916, 0x0010690278645b2b,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^20·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0036ebd6e4372f15, 0x0080de8f03ff1f49, 0x0004e4fcbe4d69af, 0x00f9e2652d73ba2e,
                    0x00b82b3b33e8252e, 0x00b0af4944b3f024, 0x00c98381cb570e2b, 0x00b67810ac7ea394,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f45b495c6c0fe7, 0x0057c7ad6ad54366, 0x0099dbbd3f8da99c, 0x00ae637e7cf51f80,
                    0x008e7114b54216ab, 0x0080d7a9adfb273f, 0x0031e906af342ac1, 0x0096b2b33584f943,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0069f93e8301dbbb, 0x00dfaa97d96e0784, 0x00c976cef11f9f11, 0x000294e1c7fe2e56,
                    0x00f0306c6b0a3ec7, 0x00048e25474de69f, 0x00a08e5783c50900, 0x008595290d606c97,
                ]),
            },
            // 2·256^20·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d0a402d3686901, 0x00a7b32bee7782f5, 0x00c44240d4972ff8, 0x004fbd7c18365460,
                    0x00fbaa769ccf1c95, 0x005e70eec7fca478, 0x009271a0edae4d4d, 0x00838f42b1bca105,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c57d4872bf673a, 0x00326bafc04fa8b6, 0x00aa18bf157b2aed, 0x00bbe18e560f8fa3,
                    0x0052cb618ee4bcce, 0x00cae6b73135202a, 0x009bf4a595e54115, 0x001117e3e290d727,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00130ff7c50fa5c1, 0x00c32bfe631c34ec, 0x00812dbd576037ea, 0x00578fd397c66068,
                    0x00a9a98dc75eebcc, 0x007d2ae6d848320e, 0x00ba4fa1541d26e5, 0x00c3bbd67e8e01ca,
                ]),
            },
            // 3·256^20·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00fb8ceb7f6fd561, 0x0060e65662327040, 0x002d3c50a984d17c, 0x00e9661abd022b73,
                    0x0019c83e6480dbbc, 0x0091083e77a26dfd, 0x0065b6cb3e837902, 0x00b49dbd50aff65d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d0b90c73f5bcd2, 0x0061b0a916c40c58, 0x0071b2025ff9a5d1, 0x007a62ef185885e6,
                    0x00240b780c0d0e6b, 0x003d0e32da215559, 0x0007f5d37c509d62, 0x0051a75bf27353e1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c51a2f6a1d183c, 0x00a07e7bd883947a, 0x002a9e6d10988bd7, 0x0047f5ca95ac2648,
                    0x003b5ae61b098496, 0x00d3c9ce8e285280, 0x0083f941fb361d90, 0x0009014825c1f9d7,
                ]),
            },
            // 4·256^20·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d89278f4926c40, 0x0089ce4b70f98ad5, 0x00657f48b64047c4, 0x00caa97561cb7521,
                    0x00d36b32ee530d22, 0x00abdd4d60d8d85f, 0x006a1246b560573e, 0x00f46d419a381949,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002f04ee636d5b95, 0x00e0b1e055db33fb, 0x00769d997daf504d, 0x0045b49dbe8585dd,
                    0x0098458a80d41620, 0x00f816402378975f, 0x009f9c6a1e17f4c7, 0x00723e37140fa6c3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e7ea96b8e22d2d, 0x0045b03b2e425f4b, 0x00f233e5b79d185a, 0x0060900cbc3869e3,
                    0x0015ec0906b33e31, 0x00a755913e7aef91, 0x00bd15378da60e2a, 0x009be25afe7344d8,
                ]),
            },
            // 5·256^20·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0037f9d6391c79c5, 0x009abbbc854d7651, 0x00b679ea5a60152c, 0x0028077877a69ae7,
                    0x001c33da1a8d4021, 0x00faba6751f34e85, 0x00e209267ad6f184, 0x0061ed152f133031,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00fe33e116c4eb3a, 0x00f4c64e7d55f713, 0x00dc9c829cd2847b, 0x004ac5bd7ac6ac24,
                    0x00c46aef3f566ddc, 0x00013cae20f22bf8, 0x0006cc410e6ede8b, 0x00e0a31fb4db3840,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004025249f0603dd, 0x0043b1bc51cbf36a, 0x00942b404def8785, 0x004ad7c2b313decf,
                    0x00f7242d41fb34ba, 0x00379f27b79786ee, 0x00cde2d78fe1fca5, 0x006d539eb4c2f3cd,
                ]),
            },
            // 6·256^20·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007a859a43bc0d0a, 0x0058e6bb015105be, 0x007fbaebdb08cde5, 0x0036224b174ba711,
                    0x0027273d94f50460, 0x00547b9fa350c47d, 0x0067ebfe9c3727de, 0x00855a0c9ae622cb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0016c86e5e0439de, 0x00cc1ada2aaa4577, 0x00e825b7b7bafc6a, 0x007d9634332f32b4,
                    0x0066a199e308bf24, 0x0002adaa7db19ccf, 0x000fd2e158c04461, 0x00177cc8f42ab813,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d728619465575a, 0x00fdea0702da940d, 0x00057d761a0d406e, 0x00d5febb60823f75,
                    0x00c39267d5b686f0, 0x008635b75e80daff, 0x00729bdd09c1fde6, 0x00ddd30836afa8cb,
                ]),
            },
            // 7·256^20·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00138d412917d934, 0x00d11636517304d1, 0x00b44832af4e4b29, 0x006a1692e268725d,
                    0x0058da84aac96331, 0x0041a649da3e7647, 0x004c56da115f89a1, 0x007901d3c136086b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f247c01f03ac35, 0x00d788ccb5f400ed, 0x005ff924bede8f81, 0x00b53cb54f370398,
                    0x0098f203db389f81, 0x004c95a90a56a142, 0x001f4a87eda339dc, 0x0046fa67982a926b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00782e1448425fd6, 0x00ef72ecdded2912, 0x009dd77f8b6da9fb, 0x00d9f878dd8c96b4,
                    0x00f4dff4c3f70eff, 0x008d3546fa34f6b7, 0x00c9311099cea947, 0x00d135589f3a22ff,
                ]),
            },
            // 8·256^20·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0001cb3cfbf1f196, 0x002bc1d04b018d4c, 0x0082d7d23faf1d0a, 0x00592234b517161d,
                    0x00b83a71efd3c213, 0x0076b2a712060564, 0x0015e04bc5619fe1, 0x00d8bb7950b60015,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00742f3319112a39, 0x00bf39c989747fce, 0x000e15fe10294d4c, 0x0009a11dd42ad97e,
                    0x00b06720093e2f3a, 0x00298aaabee52447, 0x001ece9cb922211a, 0x009a6e11459fbdfa,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00871847ac6b115e, 0x0027b420e0b9b956, 0x00c8e90d84513694, 0x00f7c55ce3ddce94,
                    0x003000af94007e2c, 0x00ed982b71d1e34c, 0x0096bb399c9d69b1, 0x00bf2afffe3791aa,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^21·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00dbfc8f2e9f2946, 0x003e4f29e8ffba17, 0x0026e4bf03ce09ed, 0x00dab95e5219b25a,
                    0x0061b54517cbc45b, 0x00fbabd733aaa672, 0x00dc538a59d43d9c, 0x00ff004d94f6e0e9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a675dab7e51abd, 0x0092ac8e3fd85fe6, 0x0090e4c6c91163c8, 0x0066e17ef1c00f9c,
                    0x00dd13c0ae1f8f9a, 0x00f9d117804ffffe, 0x00cab198c3202f82, 0x00abcfbb6a9aebc1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00dca35f28695c2c, 0x007ec13ed9938410, 0x00064b3ccc19827e, 0x00945b73900cdd97,
                    0x00f46a3a335a2fca, 0x00874bfe27b2bf5c, 0x00245478746f3b3f, 0x003fd654aba408c7,
                ]),
            },
            // 2·256^21·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00536617f66e9020, 0x00fd3415eea5c021, 0x002fa3726234d21e, 0x0077a0d226a5c4e3,
                    0x0026dab5e76c0c4f, 0x002b7b0409424837, 0x00be9080c0d2dd0b, 0x00de3040b3bae56d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e7ec01fdfa1a6f, 0x00baca5e303a6299, 0x009101f206efdc7c, 0x005546c2ff99f890,
                    0x00140301f910d71a, 0x00bbb138a1088f83, 0x00fb2f6c81ccbefe, 0x0000d0be016d1d11,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0015fd2a80e7ddad, 0x00720ec1e5a3a3bd, 0x004af536a20cc5be, 0x003287d48a0bf517,
                    0x00e5fc5889055d4a, 0x008e6dab0e08a9df, 0x009f080410dcd3eb, 0x004f990226f045b9,
                ]),
            },
            // 3·256^21·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005e1300f1d388b5, 0x001b792af42b845e, 0x009a71caf27f5cc6, 0x001d8eb31f36b909,
                    0x00e382c1c77ff1e2, 0x00332060237cff77, 0x00f037e6afab9e9a, 0x002ad71b1b2e6995,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0004a55cfb29e49f, 0x00fbba07a41c5373, 0x0031b3633b4ff570, 0x0053cadb21e3d318,
                    0x000b3225824a78f4, 0x004149c9de94a73f, 0x0026e7ff57c5fe97, 0x00e0be9b879c5935,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0075e07e123c58f8, 0x002153829e5ee6eb, 0x00a8e0d76f12c3dd, 0x00dc930490f0c72a,
                    0x00d59a6ebf5a8f90, 0x00aca6cc57391cb1, 0x0032bd6e61c756f6, 0x00a2cce48226e74c,
                ]),
            },
            // 4·256^21·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0021ae8f561c1a26, 0x00275017b525109c, 0x00c71f956615cc30, 0x002c6e544ab72844,
                    0x0053c0a1228f518e, 0x0038cb2eb96a63f5, 0x00dc5d8a81f3a2bf, 0x0045b5ade48f0996,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0076de3af6c67fa3, 0x00f8ca067f177857, 0x0049d548c68abeb0, 0x00c6a75e91f13c6a,
                    0x00d78f88090f7bc5, 0x00476b3a78b8a1da, 0x004ed4823aa5fb97, 0x007b85af537426c0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d6d03a88128c38, 0x006de290c654c448, 0x00f2ec0ed0cc58e3, 0x000761bf734a51aa,
                    0x00d558a3c410a025, 0x00043a3410ed5751, 0x0088d4135a732a1a, 0x00e32c9c88e20147,
                ]),
            },
            // 5·256^21·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b70aa01c87539c, 0x00cdb3649c6be0d3, 0x008a0fe0f4ae4803, 0x00f144bc376c9fdc,
                    0x00c0d4715433377f, 0x0084ce069cba39ed, 0x0073ae00f4e5f2be, 0x001f4f5497a6c5d9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008b4b11d99a3d73, 0x0046769fb59ede10, 0x0062e2b307e5070f, 0x00a9c7b45f0937b4,
                    0x00c9a22cb4070036, 0x00872a69899cde44, 0x002215727fb7912d, 0x00dcc3e690080769,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0070fe6e49123126, 0x00f42a942e72c330, 0x00b863d1588dbb38, 0x002a2d4dc4ab9317,
                    0x00e3db8cd1c62d0e, 0x00aa2ec946f84c5b, 0x000a2b39e3a7c854, 0x00cdefd76aeb932e,
                ]),
            },
            // 6·256^21·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e7bc5cfa0fd19b, 0x00e8cc1f0210acb6, 0x00b83e35b5847b2f, 0x003de2293adb7327,
                    0x00949b346cfe620e, 0x003503afb6e06138, 0x0074c92e0ce007d5, 0x00cebffae725f41f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000900f5db9139e0, 0x00c7289356d60c2c, 0x00bdab0c9ce8a7f7, 0x0035d22739e985e3,
                    0x00b1e4a923f1218a, 0x000c8e0c45e781b3, 0x00c68d6ab07145ae, 0x00c024b42e56fc46,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00949aa80e6ce5c9, 0x00cd30b1bac857ed, 0x006472a514fb0cd8, 0x000c391db85dcc0a,
                    0x00305824a1a38293, 0x00b2d5396f630c98, 0x0032195adc0f8b79, 0x00617aa67f1554f4,
                ]),
            },
            // 7·256^21·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00105414f8df446d, 0x00f22e990a717923, 0x00168651f07322bd, 0x004dad9761bec4ff,
                    0x00656d085acc3557, 0x00a73408a94edfe9, 0x00872c41bd2efed0, 0x00478ea1e70081e1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00603c04cdf2d06a, 0x006a4245b89547ed, 0x00043af7b2384c66, 0x00ca2e10c6dda510,
                    0x00d316f3f0859c89, 0x008967aeec8b0b39, 0x001b08b4b71839f1, 0x00a0cd09dbcba0fc,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0047aa94a78a81f1, 0x005bb9591151ae36, 0x00914509b324c799, 0x00f7aa39901e4fbb,
                    0x004c204cacc83e8f, 0x001d74739e206688, 0x002e3e0503f77fd6, 0x002e742b37e4cdfc,
                ]),
            },
            // 8·256^21·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003cb55a108d3e83, 0x00f19bd53e4d0b49, 0x0087759824a5613d, 0x0019695e4bd2dbe3,
                    0x00ec0af4b54eae9c, 0x007006c526ed6f11, 0x00977554821ee884, 0x00dee9c801d3a492,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00054382fb6bfff4, 0x009a5cc25ca19723, 0x00f390220cbdcf7b, 0x005b376a76a2bf48,
                    0x006f4edcd25ea70c, 0x0032cec00243f29d, 0x008589fade616d6f, 0x00955905070822c0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00af6be02217942a, 0x000c7df283feb7d5, 0x00d20e93bc2b1c36, 0x00d198fea774a7a2,
                    0x00564d5056595f15, 0x00321138c93d12fa, 0x005f957e55ade618, 0x0007dcc04114b9a3,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^22·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007f243d29099956, 0x007ec61a4cdc01bb, 0x00566eb5a0f431da, 0x003ff02508c5fa4f,
                    0x0051f64028181fb4, 0x00006d1a1ee9818f, 0x00deb7386ae7f9ac, 0x0001ea7feae85f21,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00538818e912f8c7, 0x008501027093b300, 0x001d6db02dc64537, 0x00e0844f1f4f99af,
                    0x00def2aad047320d, 0x00859e2810bc4ef4, 0x000bb7ebdfcda63d, 0x000fc32c3a2999b0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004ab34881bd3669, 0x00b6fb16ab0f496a, 0x008c27568adbbeef, 0x009101a0b6b756df,
                    0x00ac66f4da3626a8, 0x00a52748cf1cffcc, 0x000deada55cc75b0, 0x00466ab1af6debb9,
                ]),
            },
            // 2·256^22·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00edcea7b31c5dea, 0x00ea291ade9f103e, 0x00f615b548c2c4c9, 0x0032f66396299fdd,
                    0x00d0aede41287408, 0x000ae585fcf40825, 0x00ce6571721ef294, 0x00ca404458b382fc,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002b7fd125a94fcc, 0x0029d90685c8ceec, 0x001f3da752eaa73d, 0x00c7b73f8e674db6,
                    0x007e159bd97ded55, 0x006184c909514bad, 0x001ca7aa2c759c93, 0x0054ae6beb8a0178,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008467d38bd56a77, 0x00ce895ca8193fe6, 0x0024b27b5f63bb16, 0x00bab8d9046b12a4,
                    0x005fe4d59f73a333, 0x00cd4c9907150d28, 0x00f36deb0a964826, 0x001c7629153a469c,
                ]),
            },
            // 3·256^22·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001ba243031093c6, 0x00130eb76baae7e1, 0x0054a33b80512a58, 0x00b7805209934eab,
                    0x00ab9be9a5e6c20f, 0x00433a7ef3272c3f, 0x0000625b74236568, 0x002edb2abc89355b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ae496477ff6c23, 0x004a563042cb2914, 0x003e613d1fead8e7, 0x001ad35c0bb9ee24,
                    0x00e6dfd6bd49349b, 0x007098982fbf1e95, 0x0062a2d51b17bad1, 0x00abeb8aa153984b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005ba1dff74fb065, 0x0052421a3cc8a4d3, 0x001e16e6fb3f480b, 0x00993a13a392c7dc,
                    0x003ff37d0b4ea55d, 0x003cd0c5c7fa7303, 0x00b430e309edcda2, 0x00195b5ba4389fd1,
                ]),
            },
            // 4·256^22·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ca1e922408d51e, 0x00e4800e86864eda, 0x00cb78c1cc424229, 0x00f7a88f244adac4,
                    0x0063ebfc2e87d413, 0x00743ebc13e1840a, 0x00d024e2ef99109b, 0x00479d894165f17e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007fc42f60528f76, 0x00ed69369e3da350, 0x00ce4b4c80b6c2e9, 0x0020797b9d3b63d2,
                    0x00e414566bbcd391, 0x00699ec2333e686d, 0x001610919649d9cc, 0x00dd1cfde743ff7c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d4cfd3e484b057, 0x003d582cfa418f1f, 0x000adde61feeeeb4, 0x008dcf49dbf8b8f2,
                    0x005038fe087d3b13, 0x00b5d04a78785fea, 0x00dfcc7cb94dac81, 0x008ea7a7d0ef9f04,
                ]),
            },
            // 5·256^22·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007a41724049f9dd, 0x005b48ad4b95f0da, 0x00e28288567c1272, 0x00893a6ab7b7aa79,
                    0x001e4fee0fd38e70, 0x00ed641ad159756e, 0x009b3a1797c35818, 0x00f6023caa83fce8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00bdd5dcdba7a122, 0x0015120e724f9dd7, 0x006176613f103057, 0x000f40811234425f,
                    0x00940325d223dc9e, 0x001401b8571a0663, 0x004c369a963fc40a, 0x007f9971a0ff03d8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00309b27c36778f8, 0x006f0a419d9943fa, 0x007127829a855445, 0x00b75355bc591a08,
                    0x0055823eb80998f8, 0x002cfe4f930617b6, 0x0090c18f9b166b83, 0x00a7ee0c0d9ae2f6,
                ]),
            },
            // 6·256^22·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00fd9c125256d5c5, 0x00ad772861b01204, 0x00a3965d594d23bb, 0x00d35969f1cda317,
                    0x002d6fff0aebeeb5, 0x004319703956dddb, 0x0027f7538f1a8287, 0x0034895f425d9ff9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00743adaf2179505, 0x00ba96a861fa3b67, 0x0081f78ee918b611, 0x00ca024abaf7cb36,
                    0x0053506d2be2fa2c, 0x00a6b0e38932329a, 0x0049b5bf66098c55, 0x009009fb3a96ad90,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0045e2801946fa3f, 0x0094937f7fe6cbd7, 0x00ffd7893329be02, 0x0050f32b1d2ebe6f,
                    0x00b15aa3e340a33c, 0x00bac297e1b953ba, 0x001b7bc37ee96ee6, 0x007472615e8257f6,
                ]),
            },
            // 7·256^22·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0072a5b81185b798, 0x00413423222cc348, 0x003fe21fa1834bcb, 0x001d1bc3f38b2f56,
                    0x003205fb6cf4bfcd, 0x00bbf3435571b0a7, 0x00c6d2d513882cdf, 0x0057e42f627c47d2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e858d934df674f, 0x00687e92d9090834, 0x00bc9713684ab7d0, 0x00d0214a87ae361e,
                    0x00656f9be62ff5ae, 0x004ad310ce719967, 0x00125ddb31b7f201, 0x006a518e4c0df193,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0023818410526392, 0x00ff1ad127a70da9, 0x00b7ae66be164f2e, 0x002a4e683c1efd0d,
                    0x00a36d37c33092ac, 0x00d7f358c056a888, 0x00664936fcca1616, 0x007130607dbfe1d9,
                ]),
            },
            // 8·256^22·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0045a7edda9b6057, 0x00a74be0008be050, 0x00274e434d6c846e, 0x0023f7898637158e,
                    0x0065c1b845f2d93d, 0x00e4833c7fe79c6b, 0x00303be98038b129, 0x0027238474061859,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004535d75baac299, 0x007047af6497d47d, 0x004f34e157e7aa27, 0x00adb57463173db0,
                    0x001bc05be9669d10, 0x00a1a5b76ba5d616, 0x00ca92a17702f23b, 0x0061262bcabbc079,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008439ef3c11afca, 0x00cfcbc0ab8dbdf9, 0x006ba2a00b086ce9, 0x00b5e31543c96d50,
                    0x004fb2e71b424e92, 0x00ca7efe216a1d2d, 0x002ab30eb19f5fa5, 0x005621fb950353c6,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^23·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009ee7fe3a8a9a49, 0x006fa8eff4d088bb, 0x005d6b401c18e80a, 0x00a1776a4e56ac46,
                    0x003b0ef70804c677, 0x0001ccdeb27eda64, 0x00c0583ace032d96, 0x0039a7648d0c2166,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005f495e3a51537c, 0x00d2ea58623b6cde, 0x005ce571527368b6, 0x00c3ab9bd0940650,
                    0x0011d95650852d1d, 0x0060a899570a1364, 0x00d79c9d547120a8, 0x00c099abdca88485,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000a9cf1dbe019f5, 0x0082ab827e40a65d, 0x00020c188dd4977f, 0x00388f2f34ec3b0e,
                    0x0004e496cc684226, 0x00cd9571544c5b73, 0x00cc30da95490950, 0x00870794168899a9,
                ]),
            },
            // 2·256^23·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b34a0be788c2a4, 0x000234724857c94c, 0x00ec7e17266fe9f9, 0x0010e696ca34c70f,
                    0x003797e190601125, 0x006e725ad79c52d1, 0x007b446961e1b2d4, 0x00f95e43aeb67f5c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0055a165ae35a348, 0x0000a616b396ba82, 0x00075d84f952b4e5, 0x00b9417cc4f7fa67,
                    0x004505d37faa93ab, 0x00dd7c62b914ac2c, 0x00a5b98091d664cd, 0x006703fd375a9d92,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b1de86016589f0, 0x00ce2b7f1b5886be, 0x00389b14026f1c5c, 0x002ab22f1bbe2505,
                    0x001e431dc83f51a1, 0x006b1f75e1f4af17, 0x006bdb0b3b737e48, 0x009ffb37fbe8a7d2,
                ]),
            },
            // 3·256^23·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003185dd301af299, 0x0092474f757cb2c5, 0x00dc5ed4aa324d4b, 0x009b77b5d904b0b8,
                    0x000f3e0866b2a2a4, 0x00f64ff9e1668635, 0x00e9dc95d83ee137, 0x005fb350631700bd,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009667361e1757f7, 0x00d92a04da5435d0, 0x00155e6818f29ba9, 0x0067f6580fdc3363,
                    0x00866f55754da367, 0x0091e66c6c8b3e4e, 0x00452e3c660ad126, 0x00f16acba55a656c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002cb5ba66fa0f8b, 0x004b83619788a82b, 0x0078884b071bc09b, 0x006aa1f27fcba96d,
                    0x00d5a9007b5ff944, 0x006b7b40691e8e0b, 0x004daaa4f107ca3a, 0x0084c03f6f26b9bd,
                ]),
            },
            // 4·256^23·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009678bd2851e57e, 0x0068709c42582ecd, 0x0036634b16ebef6e, 0x00dbd048e00180d8,
                    0x008d396383518fb6, 0x00531de71c4a8693, 0x00eb4615c388ba61, 0x00ef29243bb52cfe,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0046151b59e2ff70, 0x00f13dd983802ddb, 0x0094b559eca730ec, 0x00a7ef74ecfe9ad0,
                    0x00ef2604975daca1, 0x0093d4849a369101, 0x00d0a3205e7fb7c9, 0x004ea610c90dd8f7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0062b90fb6d9a97c, 0x00ee716ee232ceac, 0x00104b17d14935d4, 0x00ebf224f99a5481,
                    0x000de705d85bd328, 0x006cded50ed8c345, 0x0015272f3f2c42b3, 0x00c66d4b3c1b050b,
                ]),
            },
            // 5·256^23·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000aeaee393c4cd7, 0x006c109dc0aa8341, 0x00a9dc280f4c18d0, 0x0060ff6f2cb13157,
                    0x009c91fae1fa6966, 0x00e3eb6ea2702f51, 0x008fd3d415490728, 0x0035d00484366cf9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004bfe6d341e1d05, 0x008bb96e065f7753, 0x00ad2a0d704d4159, 0x00e7e10c3374a094,
                    0x009f835080a33d4b, 0x002a2ca78b4a7bc3, 0x00d7515c3ea2a516, 0x0059181929d04e0d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0079c6c57876fb13, 0x00c9e1b8f9373eb4, 0x005ae573d93a1a77, 0x00d62b2f889ae10c,
                    0x003c19e73d8c5cd4, 0x00bb9e8574ffd917, 0x004d15c58c3d3c67, 0x00c27c5929e5a307,
                ]),
            },
            // 6·256^23·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00baf4d3c2af7545, 0x00be163a14794b1d, 0x00460b9bbec038ec, 0x0019660a467f4559,
                    0x00f9eae0261321bf, 0x000cc56f92b2edd1, 0x002882b9da1db51b, 0x0062b6ea9a5bd65e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008966b8be6839b8, 0x00437f3d1bbfec77, 0x002effbdca343da2, 0x001bb11ef77d4812,
                    0x007f925285649f99, 0x0039742f3cc05006, 0x00fdc3b526f038e6, 0x00ba34683015a8ac,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002cf2934dabe313, 0x005deb4dd707877f, 0x007ac70429536638, 0x00cbc66a67e3b523,
                    0x00cb657aa626c135, 0x00e4e10dbd48c353, 0x00447e327a1e28ac, 0x0092eb1ad57aa5a5,
                ]),
            },
            // 7·256^23·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000623326795f2c7, 0x005c56e2d3d790f4, 0x0084d7ec590bbf4f, 0x00326988a7d70e3e,
                    0x000b33d388a7596f, 0x00a5c74a3008a465, 0x00ba99f249823319, 0x00475cc5bb7ce15a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004e9915042e7a40, 0x00f89bca8b7dc12b, 0x00aab6ea3fe77b3b, 0x0080a9375967de8c,
                    0x001c6b6a832ee749, 0x00992b6a2f3c274d, 0x00d016f5a6834503, 0x0093f0da3c2801dc,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00da79baccef76f4, 0x00933ffaad691a15, 0x0069e6c2915ed647, 0x0043e32052d9f64a,
                    0x00b01d935713c68d, 0x0041deab04bb1f13, 0x00ee2afdab22046b, 0x002cf5a0a7f1a80e,
                ]),
            },
            // 8·256^23·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001b52e7f8c35c6b, 0x0011b5b48647ce25, 0x00ebd88431ac8394, 0x0093effb828af28f,
                    0x00461bc81fa896ac, 0x00d4124c209d2fdc, 0x002600e380ccf4bd, 0x001a04ce167974e5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009fb5f6561fcf0f, 0x00ea130188fc02ef, 0x003dc29ef8351aa4, 0x003f3614c3abf273,
                    0x00210da94e671bb2, 0x005d89e5b5137e80, 0x0088db982db0f601, 0x002ebbe9c0bebfdb,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0012b395e305f60d, 0x00dd7f2fb06d0149, 0x00b17c39f4e667e8, 0x00e69a7e098781e1,
                    0x00f6e2d149604bcc, 0x00ed52865ca11dae, 0x0089695387537510, 0x00664220b1f8cd47,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^24·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003c8bc3b878fd4a, 0x00c090b5b1421668, 0x007afa5c349da7cc, 0x006f18d08b1d563e,
                    0x0085d2e3441bb328, 0x0027accf7f242458, 0x00c7ef5eac7a5ef5, 0x003b11ee41c436c6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009ff890afd3f185, 0x005a22ee7063394b, 0x001054cd0ef463fb, 0x00c72868cbbb8766,
                    0x0093c6c56bbde777, 0x00bd13aa791b72c9, 0x002835cd4b04be51, 0x0068070ac5fa9b6f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d36514b2f4d9a6, 0x0014bba48ab81141, 0x00ef30029577511f, 0x008ca57ef71ba5ba,
                    0x000d573fe8ebdaef, 0x0083723ef5dab447, 0x00395fe56b0e0061, 0x002bf08310735126,
                ]),
            },
            // 2·256^24·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009e24013bf11b6c, 0x0096957cc6cb2976, 0x00ab96c96e5857dd, 0x00413f180f4d1e68,
                    0x0014f529feeaca6d, 0x00799e01137a6416, 0x001714a24f50f236, 0x005f020c638dc58c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a3641eee1bfc52, 0x0054adf8184c4a18, 0x00a540e55ae71893, 0x00e7152a28e7b9f9,
                    0x00a7c8016c1ded67, 0x002c1ecf83569414, 0x00a99efa62d3df71, 0x00be7cf7252ea912,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e38df2e2dba2c6, 0x003bb863cacb5030, 0x00f76aa867f27547, 0x00117a72c651f3f6,
                    0x00bba2d8746ff725, 0x000fea99aeb2f884, 0x003a830f300d15be, 0x0039c13a0cbd7fcf,
                ]),
            },
            // 3·256^24·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c4d2ca6c7663ee, 0x007494b8929ac793, 0x001b93d8116cb383, 0x009e7521a00add66,
                    0x0015bf4d454e65b0, 0x000eb3f0511b270c, 0x0020d37d322d6a25, 0x00bdc1ad57ca5712,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0016971d8c90a3ff, 0x00308ba98355349a, 0x00c6dc18fedae5f9, 0x003c33f24db7fb75,
                    0x005dce904c359a7a, 0x001082e140d787dd, 0x007e65b26f18cdaa, 0x00f1eadbce2db5a3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008dbb3363577089, 0x00217674b3293d11, 0x00ee905509a1961f, 0x00dc39cc8a1be255,
                    0x004df0b4ee349c0b, 0x007c6efbff967730, 0x006f87adc117c220, 0x003b29e1b9f38035,
                ]),
            },
            // 4·256^24·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005762f1c8546152, 0x0046263ef1d12b85, 0x00075f9a42ad4edd, 0x004214556e15f307,
                    0x00a2fd10f6c1675c, 0x008fa10976273ec0, 0x00e7745f02b28351, 0x00f7d8baeb484aa1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a30df3756627c9, 0x00e8c54e07c0af8d, 0x00f0989481a75cd9, 0x000a81a8c7e47832,
                    0x005d7f1a0b028ce7, 0x0091262eae8f6251, 0x00212f3560bf3059, 0x00b9f980e01b3650,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00dd51cc95adc051, 0x00b249a748b67df4, 0x00deecbe241662c8, 0x00aa227a48c473e0,
                    0x000389cf4cb423cc, 0x00366022b2599177, 0x00db98604225617d, 0x002737bcf5b04af1,
                ]),
            },
            // 5·256^24·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0084332f54f8ab1c, 0x00837d66ae4803b9, 0x00dc24b8ad36d3d1, 0x00a3e33c5afc7a27,
                    0x00c74d8afb8a4d9c, 0x004c86f1796a9e87, 0x006d08d27d77d299, 0x00ea51fdbae8f4dc,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009b255507c2d3d8, 0x00dc7b1c5aae632b, 0x008a492b8abd9d08, 0x0023490f878b2982,
                    0x0090df5ea86f2507, 0x00dc3e10b123b965, 0x00f76bebe08ea183, 0x004c8ba9d18898ba,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00677cc0631f59e0, 0x00c9e10de0d97895, 0x00a88103a408b4ef, 0x002cac206bc82268,
                    0x0023b02ac75c96a3, 0x00c386b01eaf42f8, 0x008c226a03dc893f, 0x006803e7bd8a406e,
                ]),
            },
            // 6·256^24·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007217975fc16c4f, 0x00b57379d9213471, 0x008e2fcdd0a6f5c5, 0x00b25c75e232eaa9,
                    0x004ab06570848a8d, 0x00a4b3ca2c73ee68, 0x00b6c554d976bdb9, 0x002a17fbbe680123,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00343850af34a685, 0x00813cf175a09ee5, 0x0073db3602bb1639, 0x00305bb44eff962e,
                    0x0066036c66fe9840, 0x00dabe1fa513946b, 0x0013135a6476bb89, 0x00a30e5960606240,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0083f6bf776310ed, 0x002c16d681202d1c, 0x002e57709513c4ea, 0x001d9409235cfe2a,
                    0x00b726cbc288590e, 0x001dd6bbb4ccdce3, 0x00c567e626beda80, 0x00ea581c2bab8a65,
                ]),
            },
            // 7·256^24·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008350b5eb344454, 0x0086224dacfc5e23, 0x00a079ffef58efe6, 0x00b916a6b5ae06ab,
                    0x00ad5c0781d1d04d, 0x000031a9db275938, 0x00c40b76ac687c78, 0x00fe682a7133cbdb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c40f43194b0b78, 0x00eff823b90acf00, 0x00878a25fc424848, 0x006d2a8b6c3f07c5,
                    0x007d939b305122bd, 0x00a35da9d04c4b90, 0x0009fa62d129f2fa, 0x0078a43493485b08,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00abcd7cb809cb17, 0x00ddc8ba45a38556, 0x003269a9f2741aab, 0x00120bcf8edf83a7,
                    0x00f8bec90110c553, 0x003e9af859d43c08, 0x00bd79db911b4b26, 0x002831a4548b03a9,
                ]),
            },
            // 8·256^24·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b4fb798ee96b40, 0x0092ed44dd166c98, 0x0043d4ca4223c94c, 0x005425fad547ff2a,
                    0x003d4242dd0b2913, 0x00d58e69371b9d75, 0x000ea8bd712fa831, 0x00642b1d460b24c7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b1781f02b1d646, 0x001a25ce2f26f1c2, 0x00a91f8858ed6493, 0x005fbed94a14df64,
                    0x006576ea9a49f20d, 0x00426d3f5d716bc7, 0x00a6ea66ffc30e96, 0x00cc2d068ff7902e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0053277a9fd2e3a6, 0x00a6b6f33635456b, 0x00725fb0a6e39943, 0x00257fb8e54ab2d8,
                    0x000392e5356316ca, 0x0031edd1b1368a1e, 0x00ebd1fe25056127, 0x00a2f22d74b03b08,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^25·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00566a2e81925a2f, 0x0029c0d79219e7e4, 0x00edf0bc1da5735c, 0x00913889ec73a41d,
                    0x003877bab0796186, 0x005ed0778a6c5146, 0x0061a72cc00f88f1, 0x00ff4d6742055248,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0013f213e00082f9, 0x0060e8304138407d, 0x0076760449cb1a48, 0x005d368b39db0088,
                    0x004781bef3d00f83, 0x00e72f5920c4f78f, 0x005b3dbf1f8fce3f, 0x008fdea569fe65b8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ccb5cedf59e5a2, 0x00ab8119bcef791b, 0x00b40e9e7aec09fd, 0x00bd39f1760d843c,
                    0x008898150bba346f, 0x001c8d368118307c, 0x00917ef13ba672ac, 0x00c6c6b2d4ef42f3,
                ]),
            },
            // 2·256^25·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006a8e232016432a, 0x006f83fa7750d856, 0x00e4568773f340a4, 0x00413e9a70a19cb4,
                    0x00cb0c700c47fd45, 0x0013e2e0b0f6d1cd, 0x00752f14a62d3257, 0x00cfd14f3d8215a5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0068b721bfbeacaf, 0x00d04300addadb71, 0x002f771ec2ee8743, 0x003c356716f4a6c5,
                    0x00ff873dc6511589, 0x002b8cc405a31cfc, 0x00057f55e3915629, 0x009c27f2f3daf5c3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c03cb074537b7a, 0x0085a87803122be2, 0x00e627f1b47f243a, 0x00af996c2edcee9b,
                    0x007eab06c20cec9a, 0x00f81366b4643890, 0x00440a32bed2f7ea, 0x008d4b0f9385c921,
                ]),
            },
            // 3·256^25·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003c574a53075e64, 0x00447ef89818c039, 0x00eee767cc5dbb32, 0x00a90f469ca1083a,
                    0x0046e1fc7ebb6933, 0x0082f75e54dded6d, 0x00e71d80b650ab9d, 0x00074ba82d4e4e55,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001449bbd2e8686b, 0x00e23fad043f0d7a, 0x00890f370cb7ca76, 0x001697dadd94efe1,
                    0x00d951f033d83507, 0x00ef9e9bdc86f05a, 0x002d95f70cea3310, 0x00860cd8e2606d7e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006656eab2ddbc3a, 0x006a401f5422d9e6, 0x0043abe16632acad, 0x00f55ddc7cae4f03,
                    0x00436d1992b3b476, 0x0021ab74ef03d44a, 0x0065f83b743c2fc8, 0x00420500eaac1442,
                ]),
            },
            // 4·256^25·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008078d99eaad75c, 0x0011566251989b58, 0x000dc7330fc78ca3, 0x00b806901e5a8961,
                    0x008088bc905c2603, 0x00ea9e976daf365a, 0x0097441640b1fece, 0x007828e9e5ea2ef1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000c814a99b0a3fb, 0x001af1c6890e82b3, 0x0004cd7ba9454a20, 0x00d77fc11f9d69a4,
                    0x00149b93c8002570, 0x00b421c85cb65c5d, 0x00a606af62cf225d, 0x003cc3310c5567b5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a0e35d3a3f429c, 0x00c0cf526ed68c55, 0x00b3d9fc24970238, 0x00bcd6f3894be9d9,
                    0x0040f21874c6349e, 0x005ec8d79ddd5760, 0x0069bee1dfd14306, 0x00aa960509b8a85c,
                ]),
            },
            // 5·256^25·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00801b58fecdf255, 0x009f597c9a08d0a9, 0x00e98c99a910fd34, 0x00d11c1cfd960861,
                    0x00fc3d18b0d3cb20, 0x00683043f4c3edbf, 0x00a98582bfd5ba72, 0x007f1338cdf07c80,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e0639d3311c972, 0x005b05b7a8966b8f, 0x00a17d379c02e21c, 0x00a24ad7d02c0089,
                    0x00da5df426831d84, 0x008a43ea836d4fb9, 0x00f27e043316d391, 0x00988449176609ae,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d9965693345da6, 0x0030e9ca1215b5ea, 0x00e317f17b989792, 0x00be0dad0c014062,
                    0x000345684cd37a20, 0x00ea305841cfbd11, 0x0016ea63d06579df, 0x00fa23b4be81c774,
                ]),
            },
            // 6·256^25·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bb92ad74a96488, 0x00908acad9e7d47a, 0x00f815206bfc8302, 0x00f2b6be764ea6ec,
                    0x00031915ff51a1e1, 0x00ab527f9d498cf4, 0x00716e921e6830fc, 0x002e83ada45887a8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0069f49080cd3e9a, 0x00585db8a29e2f99, 0x00b54f3f6303306c, 0x00a44ac90168cc6c,
                    0x00fa78285558c565, 0x007ca6b8106647a9, 0x00c17824fc66aa4a, 0x009a14fde2938ca7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0018f10f3c5981bc, 0x00ef03775b71aff0, 0x00c4e472756a78d7, 0x00e4478ee7904f32,
                    0x00926e9d73aa210b, 0x00a64df5c10ba4b8, 0x002a497a9b8c07f8, 0x00356ecdcfdccac7,
                ]),
            },
            // 7·256^25·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003ce94c5e1d3c47, 0x00d1a0f66357c5ae, 0x0077add8e06a6960, 0x00c430fb73fc5fc6,
                    0x0051250e1fb4e1d0, 0x0027f3963492ed25, 0x00e1989bd391bcb7, 0x004bc4c1dfe69795,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ad700ea6dfa18d, 0x00acdc71fce8a9d1, 0x00096a87035e6c5b, 0x00c6d2db80289dd2,
                    0x00c0abdfa36fbaa0, 0x00cbcef278cc672d, 0x0045acfe166c0d08, 0x00e0f71867f1808d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00554d5386476770, 0x008322862819accd, 0x006decab5d78b9f2, 0x00c1ec52312d9335,
                    0x00bfe97ae47d96d2, 0x0022cfc259f816ab, 0x00ea55334e9b0094, 0x00024f6770ebd345,
                ]),
            },
            // 8·256^25·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00de9e0e8e73f5c7, 0x00db415d457fef88, 0x007c201c4a8f8f0f, 0x0035ad92a4e491eb,
                    0x00fffa5c5dc12355, 0x00ef31cc87cb8a38, 0x000a11e2980fde96, 0x00761c1238999611,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001335b954c6590d, 0x0079ae0efeee2bc6, 0x00d47ec00075225c, 0x001194fdca598e2d,
                    0x0042f527f69f29f2, 0x00ecd7bc6ee1e19b, 0x00ec38ef60cfb593, 0x00cd01acf28a9c25,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ce3b19aaaa5569, 0x0069c77194f735b1, 0x00188fa2a70231ad, 0x00fe2588af4b7283,
                    0x000233b5a44cfbe4, 0x0063ff987e016c85, 0x00b92fff7ffefe7a, 0x008bdb3fb6903404,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^26·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00da8de37847e27d, 0x00ac3f7f75b692ba, 0x005b85e27ee98cbb, 0x00dac4d528a7f2ad,
                    0x007a2089db7158c5, 0x008642c30e04442d, 0x006ac6f6092e6bf5, 0x003d5abcafba85ab,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00133a588c275859, 0x0032642e8adc8be7, 0x00104717476a1d9d, 0x000801732c86bc1f,
                    0x009eceaf73bec0b4, 0x00e2318153dc4266, 0x008a320bcda8cfaa, 0x00ecde39e9356454,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a6d7f9db8d133b, 0x003ffbb0c5781d71, 0x00bb98fa40752b8f, 0x006c382df4fd7f00,
                    0x0066dfd2092e481a, 0x00724120689c6e00, 0x0030e11f84bf8e9d, 0x000519ce282b17f4,
                ]),
            },
            // 2·256^26·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00095f7b5f138443, 0x00af289745f57f33, 0x006a6819a833cbac, 0x0078141eca0f95a6,
                    0x00809972bb6f7417, 0x003c8448df20ab99, 0x00592a4fd0be1834, 0x004cb54c473f0e18,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00eb0918d26c2a68, 0x009a82d28b02f977, 0x006613ebc7d99735, 0x00a1f4a9c4ce1068,
                    0x00aa4dc37c0d838f, 0x00f9b9b7dcf6ec66, 0x00c0a7918476d358, 0x00f1f03bdbe19c9b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e1521149e98e5b, 0x00f931677788466f, 0x00935165949edbbb, 0x00964797dd6b785f,
                    0x00ce43b578055e69, 0x00b878effac6cdc8, 0x00cd56d420fa3f0e, 0x00053e1d06c5a5e2,
                ]),
            },
            // 3·256^26·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0023e4c3b005a232, 0x00a6f8cd02d5f96e, 0x006d42ae72f4124f, 0x00e1900b163633c0,
                    0x00d220fed0ab5cea, 0x00d34850654a5eb6, 0x007c9ec168d6f03b, 0x00426908718d3523,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001eae700820cfc1, 0x007ea99db70abfb7, 0x00337801aeaf4771, 0x0038d789235a3347,
                    0x005c8f4001489aa7, 0x0031984cab6ed2b9, 0x00b9662bf8805373, 0x00213a5c41cd5d92,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006b867588feed39, 0x004d5a8893952060, 0x00f7567aab4af13d, 0x004af31917593f8b,
                    0x00efd77e79954d2c, 0x00d08a39f154d73e, 0x00a054102c8d3458, 0x00bc63574dd7b42b,
                ]),
            },
            // 4·256^26·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0010c49618829230, 0x00fd3f3da26ed35c, 0x007842537af808f2, 0x0084ccb9a02ee70e,
                    0x00504fe073b39cf5, 0x0085a6a6d2503df7, 0x006ec7b54d731a46, 0x0080b2dd7679b455,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003a373a4f44f822, 0x00e7730b4a699c57, 0x00478c6a89240557, 0x006bffc338053f2b,
                    0x00efda32d46e7251, 0x0015dc11e56b3407, 0x0081ebce78269ff4, 0x0024284b84fd30bf,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007ac75296b73ca0, 0x00beed752f2aa691, 0x00a6d127f7b2d380, 0x001a85e4a14a0bf4,
                    0x00c3dc72d60fe555, 0x00c10188390da340, 0x005ca65f8c2311fc, 0x00ba04551b74fc25,
                ]),
            },
            // 5·256^26·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001c54e70803dffe, 0x00125afd771ec8d0, 0x00e6da65e0fc4508, 0x008c6e5e9c4ea476,
                    0x009b3aa045a05e22, 0x0003cd4fe94c7728, 0x00b3c649a871c434, 0x00f83e1fd3df85fb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00806c869491f598, 0x002742607918e3ca, 0x00afdf9a2716eeed, 0x0037148490105ad0,
                    0x000fc3c35fe6e0f9, 0x003e02629873d924, 0x005369b9c872927a, 0x000c88b14149ee9f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002c77f42b5ea117, 0x003786d6bf1bc717, 0x0077540c496ec067, 0x00827bb5e782f3bc,
                    0x007318b2206f8348, 0x00ae506246822285, 0x00cfa31bd385b739, 0x0050bb4114990cf9,
                ]),
            },
            // 6·256^26·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0035a845fc83ddc0, 0x0061dd9e470de6a5, 0x001404e1558cddf3, 0x001e426481f49f8a,
                    0x001b6bf980d94fa2, 0x007ef20e27d483a6, 0x00473e3af6a22a9e, 0x00b4031b933f68e2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0012e3252c3ac0e3, 0x00ee1c21c3ba5ea5, 0x00941c14a3fa38f9, 0x00e8e1113dc4a9be,
                    0x00e1f26de1b36919, 0x002ed82ac4fd242c, 0x00768687c14a0794, 0x00a0b9eb76e0cfd1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0011310f1ae69f01, 0x00f7247ace07128d, 0x00f509b8207e0fa6, 0x0019c4ec0f08a7ff,
                    0x000a26ae80d41c0d, 0x00f459002c651051, 0x0028549d0e8c9561, 0x00d3886344b01439,
                ]),
            },
            // 7·256^26·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e820e5a6c51f90, 0x00e978821feea7c3, 0x00813605d5192e79, 0x00496f6ee56944c0,
                    0x0040657744e4b639, 0x00e1e1483b2fdce3, 0x00aca7d02bbf65cb, 0x00b4d75dcf2a20d3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0065576c7604f81a, 0x0071c541235f2307, 0x00956e50d25ab5a4, 0x0006ed8ae40ca868,
                    0x00bf2838c0808751, 0x00b316690f60e079, 0x0028fa1e0b8d97f2, 0x0063cd0b793afb8d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00215b3ea1a92989, 0x0029190f00c69339, 0x00a372c37cc6a3ad, 0x00c8a7bb90c30efb,
                    0x001bef85a718feec, 0x0010f5ef1758cb9f, 0x002760ceeeed1656, 0x00bcb6950f56ab40,
                ]),
            },
            // 8·256^26·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0027a687ac07790d, 0x007f522557512ffe, 0x0057f4817b59bb07, 0x002841706462deb0,
                    0x0069e216a5aed8a0, 0x00aa8160bf8d5c5a, 0x001bcde7db9f4db6, 0x00d85eacc8de35e7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b72565439fa73e, 0x002fd89230123e3a, 0x001173d7ea5c5982, 0x0002cace1511e753,
                    0x0049f79692be8fd4, 0x0084450fbc3a5c1d, 0x00994c58bc07e226, 0x001cb5cb9da50d8a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ed897bc3e06f44, 0x00ee5497b3fe5970, 0x00f01a07efa899ed, 0x00f617a448989fd1,
                    0x00759884317dd6b1, 0x008b07dc401be601, 0x0091a3eff8967ff4, 0x00ce261e76339e45,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^27·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0054760c3c40a256, 0x008b1a23711c22a2, 0x00453ac073b06fe3, 0x001d8fa1463f9577,
                    0x00c8fdd5c1bb4607, 0x0004b9ab05732de0, 0x0015afd7f5be31e1, 0x0037627c48a5be16,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dcbee4d24f3338, 0x008d9b94d77247f9, 0x004345f499e211ca, 0x00612557d3ea763c,
                    0x00185b9938103611, 0x003b5bf4ad00b051, 0x004c45d06d13949e, 0x00a9bc691fb376d1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008ba9aead5d2853, 0x0073a9ede2153502, 0x004dafca633b1b5f, 0x00f08a779d3e0a6c,
                    0x005730dcade4ad1a, 0x00f6b681c674f443, 0x0096fafdc86a9dee, 0x00f89fa29541ea22,
                ]),
            },
            // 2·256^27·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00cf6f3197ff30a9, 0x006853b842147739, 0x000f9f23e727dae7, 0x00427ea812d6d558,
                    0x00a0e7dddd67fac2, 0x00472b7fbddf3292, 0x00973229cca132b0, 0x00f8c4b13d7453d4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0068475197609a7c, 0x0022587d8ee337ab, 0x00638ad473131646, 0x00e44844b6d7b7ff,
                    0x004e774b142685ef, 0x007b55883f03e5e7, 0x00b3022e6665c72e, 0x00b6e940da5ec34e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00fc779e4d56f7e7, 0x0014830c158c9173, 0x000dc176ef83faca, 0x0094cf4785a767d2,
                    0x003106507ec885bd, 0x0076e56f835c653b, 0x00f45bf665ad0c5d, 0x001f59a24bb1196b,
                ]),
            },
            // 3·256^27·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00286cbbfa489979, 0x00e2bee3300b5651, 0x002dac70c1866f43, 0x00e462b4d365769d,
                    0x0009a99b13ad5b4e, 0x00c45d8742b0081a, 0x00070440d60e4181, 0x00c2c74046c364c0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004409a3af8380d8, 0x00b84e43ea6fe37b, 0x007608b4c57bdd98, 0x00559d1ee2ec1a84,
                    0x002a25c2d9f4007a, 0x00e3b744fe058823, 0x00e92f35b56783fc, 0x0013259a2f4810eb,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e511bac2bbac4b, 0x00cfd53f549673c7, 0x00c46e5c9f758970, 0x008a61e34436c5f8,
                    0x0005ca90025c663c, 0x00e33081caf1eea0, 0x00c515acf72a6864, 0x002d5df9647eaab7,
                ]),
            },
            // 4·256^27·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a35e118a56bef4, 0x004db77bd2080a2b, 0x00ba3889790e540c, 0x000becb18dceb759,
                    0x008f702c891caea4, 0x003b97eb4068b0e9, 0x0094b8c2408e710b, 0x00bd2e09bad16271,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00cfe231d892faa4, 0x00a1c2dbd78078c1, 0x0000769047f0bfce, 0x00416afec8adb61d,
                    0x00e4f7fddb33d699, 0x006ec7e0960431ae, 0x00bf60aeffbb9d3c, 0x0005ca5954ceea15,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004598d0af275c35, 0x008f29778632c096, 0x0006685b7d433ae8, 0x00b3f096f65a49f7,
                    0x00d6a532686ba4b4, 0x003ea8d89079baf0, 0x009868677fa881a5, 0x00c4efaa16394dca,
                ]),
            },
            // 5·256^27·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005a33d08dbc07a6, 0x00c9b90b98ed65ee, 0x002c2d7b9144fb3c, 0x005750b2ebae3063,
                    0x00432ef17b1d66ad, 0x002a2bfe10f4209b, 0x0074b987b6ffc46b, 0x00323fae9eecd02f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a713dad5200a24, 0x0040ecf1472f5969, 0x00ae39b078c15581, 0x00339a27497d423e,
                    0x003b422f65e1e50d, 0x0089941f1a0eaf20, 0x0064a59357d2aaf3, 0x00fff9b2c883f7f4,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00f33a145ca75909, 0x004ed1fcccf5e5f9, 0x00ab1508aaa7ce2f, 0x005b2cda6746cb79,
                    0x0051452c83faa739, 0x006019c15896905e, 0x000f6caebc09c1d8, 0x005b6a7cd4124790,
                ]),
            },
            // 6·256^27·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004e259606598fe6, 0x00c143deac7f445d, 0x0071c86e7159a208, 0x00180bb364f34bf8,
                    0x001f097b32dcf195, 0x00b245fe473242f8, 0x001e63d2e40326e2, 0x00e3905102833af9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00446f5473692eee, 0x00264b339d037cb8, 0x0009c2365cc1be23, 0x00ef3c232f39f7c8,
                    0x00a22dcebca702e2, 0x003fd7932d2ac45a, 0x0063f5b41f17a31b, 0x00acffec850b6fd6,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004960568deeec16, 0x003bf6296171bb29, 0x00216841e812bb0b, 0x00a813a216bcb81b,
                    0x00483b40685d6f24, 0x000a85dda5144dc1, 0x00dbb129bfb577d3, 0x004cea8683c53f06,
                ]),
            },
            // 7·256^27·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006292e5a45e177d, 0x001e801d375ba805, 0x00a694e57099d81d, 0x00c4a84d8c0db15e,
                    0x006a6f5ae62bc8eb, 0x007b9e0fa08f271e, 0x0000847c52af6d17, 0x006b2ba8e2be8b91,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f3538964be766f, 0x004900c734412ce6, 0x00e99671bc865e4e, 0x00fc8895e6d96009,
                    0x005eaad33ef93b8d, 0x0039f94a6d6fc72a, 0x0077a2f24f3c6cdc, 0x004ce7ee500fd6b8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0074d4739ba3916b, 0x009b6d0a8b0bb3f1, 0x008011fa1b12a8e7, 0x00fb14ed2b772d60,
                    0x004a96dfcafa9c43, 0x001c3378f823d2e3, 0x00f85f73fc8a209d, 0x008fd555066df547,
                ]),
            },
            // 8·256^27·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a45447d22c7f76, 0x00efd863ed192db7, 0x0025fbb47e0bb7e6, 0x00868449f0ea7124,
                    0x00517ba37048187a, 0x00c6351f85bebe3c, 0x001705f77aa51223, 0x00b614cd31eabeda,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00168eb53d8de208, 0x0061ea31d2a05871, 0x00d563ec89cd81ce, 0x0062d237c3ed0945,
                    0x0081f50cdebcc549, 0x00cc3e46df65239a, 0x0074d4eb3b665262, 0x003c7387d667797c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0013b85343f7a010, 0x007ce55e565a9641, 0x00eef6bf4e90444f, 0x00a4cc2c4238180b,
                    0x005bde2ded9a8bb7, 0x009ac7069937e9c1, 0x001e0a159ca612b6, 0x0010149b2d7eeeef,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^28·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001bc958993530a8, 0x001d9a49d2ca5825, 0x00ef9657bfe310e0, 0x00d8d9de61ef38f4,
                    0x00063c9ec2277505, 0x0031b74789db4cab, 0x009b98b13366c39f, 0x00c6eb839057d9c2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ebfa2483f600d6, 0x0074124eba6c8944, 0x00f42e8999e85306, 0x008e4c67673ecdf0,
                    0x003f933eaa87198d, 0x008e39a01d45d6ca, 0x00efee49dab2a16b, 0x00107262d5678e09,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009935e0ca763217, 0x005afa0df0fdbd8c, 0x00e907c5466f5d19, 0x00397593de53e518,
                    0x00faef3c9b1ee708, 0x00428861aaab1475, 0x00973a1830fa57e1, 0x00655688592ea5d6,
                ]),
            },
            // 2·256^28·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00688c8ee97bcaf4, 0x0087046f394d6172, 0x00da536906865ce6, 0x006894a30f570cd3,
                    0x003900d0e6d38669, 0x00e17c3af80e93ec, 0x00b6c3b6702a8564, 0x00cf5483c01e6e35,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d08e43ea0ee4fe, 0x0092052a4fde8752, 0x00888a092afdeb5f, 0x00146502bc80b8de,
                    0x005b9bb702826ed5, 0x001e284ea6f60f41, 0x00621b02cad7edc6, 0x00ba65900ee8f1db,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007227cffbaeff28, 0x0016f60d8622ced5, 0x00346ddd80ab7d57, 0x003867a5ebb47544,
                    0x00eb1559e7c2b998, 0x002e2322fc661d8c, 0x004bfb19d76317fd, 0x00299122c2d6bf48,
                ]),
            },
            // 3·256^28·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00014328a0acb0db, 0x005c6dced6810d79, 0x003ed4827d568446, 0x009c622cb0dd7bb1,
                    0x0024fbe056da24ce, 0x00861465a80678c6, 0x00a51a519bbace73, 0x00fdcf3df94df8ce,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001d30572a7bb173, 0x00544ab7a245e279, 0x00b7d1555e24377e, 0x00196238a5b82c4f,
                    0x0062a1625e2e8489, 0x009df31d35daa8f6, 0x0024c149679e5f38, 0x00c27786048a62a8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0039511ce542fe9e, 0x00b65046f157f71c, 0x0061106430198d0c, 0x0081aa4dd84bca6b,
                    0x0042e7d582b2c3d6, 0x00918c655aa40d69, 0x00cd99decbdf1d16, 0x009674351e66721b,
                ]),
            },
            // 4·256^28·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b56ec4ae3a404c, 0x00c530f11dc48fa8, 0x004757e55a2b3df5, 0x007d8f25e1d106e3,
                    0x001fb67aca2fee61, 0x002b6eb9008b2abc, 0x005310d32819dd7b, 0x004fadf6e3e03c19,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c04b5d90678dae, 0x00e5206a2763650d, 0x004889f3756b75dc, 0x00356f9b1f8f9e30,
                    0x0013ac4155de611f, 0x007c10d5fa2bead5, 0x00e39a645d8edda7, 0x009e67416225342b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005816d766389a19, 0x008e56d50e223211, 0x00cbe23d283fd52a, 0x006ba6c569322a21,
                    0x00e438b28e277501, 0x009cba6c11d221b5, 0x00537da22d18fb00, 0x00b9fcbb6e261f0c,
                ]),
            },
            // 5·256^28·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c198676ff3fba4, 0x00aee739019cf56d, 0x00bd217d4ea9d8d6, 0x005296eb7afe3d45,
                    0x00534bf20ecc7626, 0x0037818109eb8690, 0x0039ef9fd75910aa, 0x0074f3a489f5fd42,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008dd7f8309219f1, 0x003b8b071b1e0eb6, 0x007083aadba1b076, 0x0011edb5441b8064,
                    0x00b65eba6f86a0a2, 0x008069cc28917afc, 0x001b1895e2aca230, 0x004950f2319b9fa7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008383aff68f67b7, 0x004393f9a9b4ac14, 0x004358d1be6ad8d3, 0x00ad45c34ece0ea9,
                    0x00336eb3c2c00ec2, 0x00c403be93807c59, 0x001c335424dd739c, 0x00c6b9b3cc9faf8d,
                ]),
            },
            // 6·256^28·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001aa2ab3f97cf74, 0x007bb99300e316a8, 0x000735ce9d1facdb, 0x00374fde164332ee,
                    0x00a44a25c2a51087, 0x00cf5200f7a11d9c, 0x00b98808fa048a1f, 0x00bcb4385e109371,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00773541be7abd97, 0x00bcc41182fe91cd, 0x009259410ea29c7b, 0x0070e8cea6b02bae,
                    0x000be2345830196c, 0x00d52296bb238ed8, 0x00b82bf60035279d, 0x0030df7340db0166,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b0ec92a42fba75, 0x009999c809d770c9, 0x006a82cea55ea717, 0x00acd1e34b9c9e43,
                    0x001ac3009a1dc7d2, 0x00517a631b4545fe, 0x007f30182c02a560, 0x00c899632c19ebe7,
                ]),
            },
            // 7·256^28·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0054ea2a2e4dbf76, 0x00a88408b32d2f68, 0x00c0bc29350808be, 0x004b4cada96c1ef3,
                    0x0095375c003c49d4, 0x00c03980fffc8d4d, 0x00cfa3518b88dcde, 0x00fd29dc2fbfe2e1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006e3c997f7d6120, 0x00be97fa7a8a0b9d, 0x00aab104a97008b9, 0x00873535620a856a,
                    0x00c36cb90c53ce15, 0x00f074a1f395d041, 0x00c911e46cf31d49, 0x00cb128c8d499080,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00905e512bed429a, 0x0001b85ef297b93c, 0x00b213163b869802, 0x00de18d8b9a43468,
                    0x00b483938498592f, 0x00345da290bec247, 0x007beeaafd16f603, 0x008bbbc72fd17973,
                ]),
            },
            // 8·256^28·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a7e3417dd17390, 0x00d52e0647f7086b, 0x00beab2e17c5e37c, 0x00a4f2fe80798439,
                    0x005840c957a630d1, 0x00f017d28993076e, 0x00534d4bcd320239, 0x005a1ae496e089cd,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000c602099f21a48, 0x002b53a25b2039cb, 0x00d5ab9aa8def643, 0x000d9f1254299593,
                    0x00b9c8522e3c319b, 0x009f69acdba28e7f, 0x00d13de5bf36e006, 0x008c0cafb17f261f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0077cf10be22fee1, 0x00bf8a0bb6f0a43e, 0x00571495e7a87851, 0x0065129bbf1aa506,
                    0x0052fb45400a80f1, 0x0004f23725a02dc6, 0x0097459a8e6ef5b9, 0x0024bb1a098d87e9,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^29·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b5bf434f3fe462, 0x00fe2a105481e99d, 0x0067e9535dbb778f, 0x0089bcdf5ca5beec,
                    0x0073fe508773f4f3, 0x00834956ff332070, 0x004a628d101ea03f, 0x00f0c1eae162d6ba,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0095ae1c4e7feb1f, 0x00a2a0eb17ae85d3, 0x004aa0fc94a8ee8a, 0x00b7818664c3f367,
                    0x002cd9e658e8d3f5, 0x000e46f75e37bc20, 0x005b14bf312571d3, 0x00359d0f5be066f7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0052083a22e0e07b, 0x00d0647eee470555, 0x005d6e652a428af3, 0x009d8ef38e925159,
                    0x00ad839b05a3f182, 0x0012fe6784318d6f, 0x00d10cfc7bc070e3, 0x006d244ac12fa90e,
                ]),
            },
            // 2·256^29·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d7d12f2bc89088, 0x001919f2b2b4c751, 0x0062c02618f4d6fa, 0x00af033bd0b1d7fa,
                    0x0053396dda170874, 0x00841228a970b41c, 0x00b186e855e1f469, 0x00ccbc6d308f83fa,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0026a8495e9a6398, 0x00fa08a44bdf9305, 0x00ff72b0493513cc, 0x00d4617367d9c40e,
                    0x004ee8c2059ef02a, 0x009d02672c86af09, 0x0061ef7e632cc318, 0x004cf9d6566e8d35,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005d61d752616fc6, 0x00348744ae7e34dc, 0x00b4764c11dedbb5, 0x006c133b645fb04e,
                    0x00ce1c8c3ae6ea16, 0x003d7045c1e5e6a7, 0x008be29db8755956, 0x007765aa69df2188,
                ]),
            },
            // 3·256^29·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00401ffaa372fa6a, 0x00800802167ae7c3, 0x007e2e81d061fcb5, 0x0063b930982c231f,
                    0x003cdd2d750ef6dd, 0x00b149b69b61136c, 0x004a0d4b824bd86d, 0x009789b80ab8549e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00932563239bc63f, 0x00124d013adc428f, 0x00fc92420d6531d9, 0x00e321fef1bb9734,
                    0x00cd03a096203c84, 0x00fb10267d7862aa, 0x00b96d46613e10a0, 0x00735ea40973f595,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0016343d7c278f47, 0x002b3a84a410bb53, 0x00d979a950e2776f, 0x00d6bf2cd32f33db,
                    0x008565eeffbf47f2, 0x00f656c226f63485, 0x004e6167cdb5117e, 0x005e6eb036425d4a,
                ]),
            },
            // 4·256^29·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00cd27b828d7701a, 0x008f1d396dc30909, 0x001c423c44a64efb, 0x00a0404f1dc61a02,
                    0x00701dc94f645ccb, 0x00379aa701308530, 0x00c9d987a765c1a8, 0x00d53d663f798e4e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005d1c834a366279, 0x0023395b9c098179, 0x001b82b58c72c999, 0x00a062e7d2d98fc7,
                    0x005dda810a59874f, 0x00db7fb1b5381ddc, 0x004cf4b0d3a84b00, 0x00667f9bd2b2b80a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00eea34766fa107f, 0x007c6c29b688152a, 0x00c89fbd2312e950, 0x006780f6a4374a53,
                    0x004b2b8bd4a7df28, 0x00314917eb0f6ca9, 0x00214b15329fe7f1, 0x00c9bd3ab3a6605a,
                ]),
            },
            // 5·256^29·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00503ce2f552b936, 0x00e0cc20c2c72d60, 0x0014764407bf1506, 0x000527f481fd411a,
                    0x008cb8090d82be27, 0x0046db310512b96c, 0x00e02067876269be, 0x00194f152efb4cf0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006f048a6258397d, 0x00b84d31b9cd1efc, 0x002ece71008b67e2, 0x00397c651f6bb22b,
                    0x003aa73d8c703ce7, 0x005a9be3d02f8a63, 0x00d90baea49f90a4, 0x00763a268ef01e34,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ce253436dc8eb4, 0x001867e4511b1697, 0x00cbea2d1abc7dea, 0x00fa7baf71f47e20,
                    0x00f6e62dc6793c17, 0x00e598712242dddc, 0x00d1a1345bc503f2, 0x000a43b117b59bb1,
                ]),
            },
            // 6·256^29·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00269c76db199d30, 0x009af390db58e9b4, 0x007cd5d0c2516f26, 0x005892c4ea3ac00e,
                    0x00b43353fa23a0c4, 0x00072fe7f0ae31b1, 0x001af6cec2ce654b, 0x004cc7ba5a55e6ae,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002df4df5d601569, 0x00e8a6fc84a56a6f, 0x00120052bf8c45bd, 0x00f5021eef3f8631,
                    0x00e003b59ea14f66, 0x00518b71c4f229a1, 0x00153adfed2157ef, 0x0097a941e62495e6,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d17d641e0962b7, 0x00e401a32dc59d9a, 0x00a19b52e35a59e6, 0x00e7a90e5ffb3182,
                    0x0037977d49a80d3a, 0x0019fd3559b864fd, 0x004099ca52819e59, 0x00da63bb913e10a5,
                ]),
            },
            // 7·256^29·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0043c221be1bd3d5, 0x000a37ba86092ef8, 0x00127b27924f20de, 0x00ff10f649d5789a,
                    0x002677988bddb259, 0x00626d3ed971b0c9, 0x00a00982f6546c36, 0x00ed709c29e6de4d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0065a89c41f3ada8, 0x008996ae046457d0, 0x00f26ead62141c5d, 0x006dd08346c3e0ae,
                    0x00e50c149bde206a, 0x001fdf4068f6935c, 0x00e67c41606e8923, 0x00d71e70dcf3531b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009fb62dbcf1679d, 0x00b86bfe50aa9efb, 0x0091c097211d6338, 0x00e2bca5cae8222c,
                    0x008433e458024731, 0x001c0bf5de3c08c8, 0x0014e3ead6858dc5, 0x00a2de343e549eb1,
                ]),
            },
            // 8·256^29·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f2aa5653a627cf, 0x00170a7f7128792a, 0x008e4d2c196afffb, 0x009918ef68f7610f,
                    0x005b819c83370211, 0x0040ef9cd3bbea80, 0x00ec41002aaa7304, 0x00f16dc9ba74d719,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0091855fe00d464d, 0x0094a39d041d5ade, 0x00ed5227bcf35263, 0x002ddb3206718eba,
                    0x00882e7ad0a04b74, 0x005c1a195603e14f, 0x00f5280afbb5a061, 0x007a9ab54d8a1d60,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002556783c8988de, 0x00d510b723f16545, 0x000411c3aea58848, 0x00588911abf51eaa,
                    0x002d424c5484ead7, 0x004ad39a8118a6c2, 0x004fba78aa4bb54d, 0x004a4380dbfa106d,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^30·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009d4dc875c1dd7e, 0x005fe0b000aa4a86, 0x0090c391998f684b, 0x00c22a0036486cec,
                    0x003729f3b214f37e, 0x00734ce9bcc69015, 0x008e096e2630e55c, 0x00d88348048832bd,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a09d27eb436976, 0x00545c487afe9a60, 0x00751209fb4d879d, 0x00b1695364befbed,
                    0x00ce108f6f9248f1, 0x00abee7a73bc6f42, 0x0008f797a9a152e5, 0x00c6f42d9fcc5821,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a832c5e9483b7a, 0x000eb909cb7e9a3f, 0x004ddd207c3debdc, 0x00eaf178e510dadf,
                    0x001ec4c356391c19, 0x00c4d6d82a4ffdab, 0x00ac75861c76acf3, 0x00aebf5b69d4ed9b,
                ]),
            },
            // 2·256^30·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00cf42260649c2b8, 0x00693fccbc3d0ec5, 0x003599f652783ad2, 0x00ee85cdd02607db,
                    0x00e6e8eb272a1ec4, 0x00b2b74a10a18633, 0x00991d3380825ff2, 0x004778696fa9bca3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e4a50d1d988721, 0x009e855ea3bfff2e, 0x003bba2e78e8fb33, 0x006cd72595a6ad99,
                    0x00cda756ec78f7c0, 0x00659d45ad5f7140, 0x00bdaaae39138f95, 0x00d6d48bfa25d3ce,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009a351076c848b6, 0x000de4736c5316b7, 0x00510db7430cb9d6, 0x00a0d6f5fda2e306,
                    0x00c0cabe80c7c8b9, 0x0079aa92c8883f9b, 0x0000ee9e8b9b0f15, 0x00e08e1901462677,
                ]),
            },
            // 3·256^30·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e6c652f1d8c0ab, 0x008febe61c90fde7, 0x00953bb259295df3, 0x00a67b5bfdd71fcc,
                    0x009b0820dee0ec81, 0x008dbc0d95951a70, 0x00b05015d299879a, 0x0030d54a112f7297,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e65a953f4ca07b, 0x0031e67e7c3a79ce, 0x00cc1bfed8a77f1a, 0x007049debc72fa0e,
                    0x001d888684008ccf, 0x00663935df52f930, 0x00692e3abd06eedd, 0x00fd25544bfc0e30,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ee3d5e5641b0ca, 0x00f7195c8b35a7af, 0x0005eeaabc50a6df, 0x0054f657db7b85b4,
                    0x00c9f89257a81c61, 0x00ad9af6635eaa59, 0x00dbc934a0d87ae6, 0x008ad376c801e166,
                ]),
            },
            // 4·256^30·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0085336cef08cbd2, 0x00bdddbc74213104, 0x00eb24d3f9371534, 0x00b19d503cb3e0f1,
                    0x005cfaf107878ea7, 0x00c8d535403377a9, 0x0091e22c1d5eb03b, 0x007bc5f81d57e20a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0078b426ac26bfe3, 0x00b324bf1b3234fc, 0x0075317d9fffd874, 0x006f2bb1107b721b,
                    0x004adc5e271c0284, 0x0085a8a886714a4b, 0x00becdcd27a50c6f, 0x001d713700d60fef,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00af9ca1795b3076, 0x002bf5a98804ae7f, 0x00a5d6258a0456a3, 0x00de9682a30cd64e,
                    0x00a8e8120a3d08d2, 0x00d7543127794a9c, 0x00147dcae4769b6f, 0x00674d0fb478386a,
                ]),
            },
            // 5·256^30·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f38d5fce5af708, 0x003122e4ba42add7, 0x00ec1c665f1126d7, 0x00d80026f27c95f3,
                    0x0080f26745df440b, 0x00330e1905fcc9df, 0x0063b45cc7900e02, 0x00299e643eeaa926,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008d91258fac7692, 0x0080a7329a3ccd6d, 0x0052cf3f4147f3a8, 0x001427ecf243eb4b,
                    0x006994094dee3d6e, 0x0084d6495a2dc1d6, 0x002a2c828230e1cd, 0x008b137bcf3f086d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00562394ae700d0d, 0x00d135d62aa82a94, 0x00ef212e40b11691, 0x006b85ae4e353590,
                    0x001a4720cfa7818c, 0x00b2cd611cf0fe20, 0x00ace3417f114658, 0x00805717cc18a0aa,
                ]),
            },
            // 6·256^30·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004e135eec80a43a, 0x0008a9d7953dfa67, 0x00f57431e182e155, 0x00c4a584385ad794,
                    0x00a905c2268528e1, 0x003165c31e4826f4, 0x0096c521365141c1, 0x004e9529aa1891c6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00aaa6dd32764cf9, 0x00167935cd5085a5, 0x002b228be6393a62, 0x006ff68c119ef13c,
                    0x003d0415fa0a300e, 0x00d77906cfcb15ee, 0x009de28de30a36e2, 0x008af5e2a7577fc5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003594aeb1a8bf2f, 0x0025d1587bb380da, 0x00269837af0ac949, 0x00bab3958987e30e,
                    0x003b2b675d6555f1, 0x003efbbe40697b00, 0x00460b033f8beaca, 0x0003e283e625c60b,
                ]),
            },
            // 7·256^30·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009411075e925632, 0x0017709156d987f6, 0x007a0d34429ef995, 0x00b7fed69f63671b,
                    0x007ae073d72f5067, 0x0089867b368e6f6f, 0x00e0e91631ddd043, 0x002fb4ff50f489af,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0012a58b629be547, 0x009627cf567155d9, 0x003fb96553b3df11, 0x00d302d0094f16dc,
                    0x0026120587b48294, 0x006eeb5337392f32, 0x00e7709c1a0b19ce, 0x00d3f9040727c164,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0075e6666cab90c9, 0x00c9ad53eedbb485, 0x00d15b7afac87fbc, 0x0076a1d66fe3a4bf,
                    0x00cde5c44c016384, 0x00ea3cb9f1c12af5, 0x0076d53af0f6f6f0, 0x00cf74b0e69a8e14,
                ]),
            },
            // 8·256^30·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a91290a548c67a, 0x001459ea5f2131db, 0x00bcd26246fe0309, 0x00c25dd3fc24db8e,
                    0x008747660824da60, 0x005e8f32d4a6c559, 0x00597cfa4387ec41, 0x00a08f4892e0c9d7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0060a667ed07b775, 0x000e52ff51e6df8c, 0x008411ed3138ff81, 0x00b85c7940a0823c,
                    0x00176a90e0d8263b, 0x0003ec5fad4877b3, 0x005c901f207856d2, 0x00d4f7ec0bb848c2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001895c227f6dad1, 0x00a7d2070f3b3d42, 0x009439377027cfa6, 0x002746ff642466f1,
                    0x00b3d053fc745d54, 0x00bc893a026fdb86, 0x000784a150e0de8e, 0x000b8b26da9531d7,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^31·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005a2874ef76b1ec, 0x009e233bbe92b9eb, 0x00cb4bd0c967b324, 0x009a3ed78fd49bec,
                    0x00793515006e4cd8, 0x00d70987e4060a55, 0x001d7b6b52d3b042, 0x00729911fa51bff4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005620e3738cb36f, 0x00874b1ca79f536e, 0x00f5bcfd87fe5cdd, 0x00d1648d5437b035,
                    0x00d4c1c59a71baf2, 0x00da27edfa96aef2, 0x0057b7f80ef3df24, 0x00ec221c30bd9554,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00abaa80053f5b7a, 0x00cde969616d109f, 0x00a557b031e67a3f, 0x0026f0c9c7099fef,
                    0x00dbcb081939526d, 0x00009f88d1684887, 0x0049ecf4214a42a9, 0x00c08f3bec90d002,
                ]),
            },
            // 2·256^31·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c8958796355193, 0x0019a147a8efc5be, 0x0099cb4780893ee0, 0x008a88847b29a00f,
                    0x0060ff52aa61a854, 0x0081409a1d16fba8, 0x003ba9434d85afd0, 0x00ebbf1a7da372f8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e1f49f8fbd5762, 0x001b5c3f7fc4f45f, 0x00de681edef7cc56, 0x007f9553a1f62599,
                    0x00eb546e540eeb1b, 0x00f95153ad0a5af5, 0x00cce4e0f6792791, 0x00c874d4078e1391,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bdafe7e2ae5023, 0x00e4b5df4e056d2e, 0x00edc0d75318ff9b, 0x003348a660ec38c0,
                    0x00dd8a240e9d6ff0, 0x00f9f04b488bfce9, 0x00d5572624755a9d, 0x00844f43fac530fb,
                ]),
            },
            // 3·256^31·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002191677ffee05e, 0x0035964ff91bcd05, 0x003e8a09ad547fd2, 0x00df5b6f4e323d68,
                    0x00d47a5af3d0df5b, 0x009686270f7e4a60, 0x0063d6956eebb8c8, 0x00b2577a6f4c1598,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00bafadc03485c0d, 0x007a36cbebe917c8, 0x001b783f037ddcd0, 0x0012450b8b0e8aec,
                    0x00269de823c6e092, 0x003ad23d2f6d5315, 0x00a41abc0cfafb90, 0x00e908363f7b3935,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00842d0c857918db, 0x005f0f3325e1299c, 0x009722fe52378dcf, 0x0029bad7a1c2b9a3,
                    0x00da1a46edf59806, 0x00530dd914309e79, 0x000fac4cb221390c, 0x00c5f339693b2df2,
                ]),
            },
            // 4·256^31·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00edac92d4ce9b79, 0x006664c6f240be6b, 0x00400d6620a7f452, 0x0045590c1e37af00,
                    0x00683547182bf181, 0x00c2a985e2b6f12a, 0x00b3d4407a83387a, 0x00382f2a0315a669,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e6edcd41ac0f4b, 0x004fd5be8533ef10, 0x00d6a29a484080cf, 0x006406f049874b16,
                    0x002f2a3880e9ae6a, 0x00f0de3aa46c4ccc, 0x00b0a36818dea4f0, 0x00c8fbcf3aa4e7eb,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c5d26bda8c2cee, 0x008ee14670adf3dc, 0x0037e143f170d625, 0x005b50fc96f94aa5,
                    0x00d58f0489f42f97, 0x00c18de24ef19d85, 0x0048e8cb3b88c142, 0x00192aafccf8375c,
                ]),
            },
            // 5·256^31·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000c7c4f1010f711, 0x007c70a84a14e61e, 0x00d9d4fecb85198c, 0x008740574450d43a,
                    0x003d5fb116a9a97d, 0x0035dbb961c9a1cf, 0x00629a2abd362c99, 0x00af3d861a1cdeef,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c5448cf07d88bf, 0x004755284e66fc95, 0x00dfa754e1863e5d, 0x00bed441a54a0fd6,
                    0x006955b084c5658e, 0x00bd610bad1c66ca, 0x009e7fe1cde9bfe0, 0x000c0577b2621e9e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00463de8165c379b, 0x00ed5b24a0a4cc00, 0x00a19ac270bd220a, 0x00917dd38b923953,
                    0x00c4fbc50c1ae5c4, 0x0017b5824603fc09, 0x0091b4787818c650, 0x008bbfb41c868bd7,
                ]),
            },
            // 6·256^31·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e1591b1932a2a6, 0x0072218d39bd248f, 0x00853b86649e77d4, 0x00db5ffa5a1ce72b,
                    0x006cdfc2278c64ff, 0x00b6b9557a252329, 0x00d8177c14d7686b, 0x003650185c63ad85,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00cc9d6da8f7899f, 0x0070f290b6787104, 0x0087300749b81cd3, 0x00c92e70d0837792,
                    0x007d15671eb10eff, 0x00d7652190916ecf, 0x0077323e559189a3, 0x00b1acd6b246c99d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006b6b46d3287420, 0x0055d6358b0d4086, 0x005a7c1de9e25d97, 0x0084b06e7f542020,
                    0x001703a4fb38cedb, 0x004d5e1b069764c6, 0x00511d9feec2ba2d, 0x00739873be121493,
                ]),
            },
            // 7·256^31·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002fe4f159f5f6b5, 0x00414c4b266af68c, 0x0067dd437fb0bfd4, 0x00f5babff403171c,
                    0x00175acf975c007f, 0x00841eae068517a0, 0x00c34387bc4a490a, 0x0040386b67def1d0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0058b7db0540af3e, 0x00534e84b7f7b200, 0x0058b6c68a01dc45, 0x00b6ba8f8888e866,
                    0x000fa9d8f26f44ad, 0x004b98a14b70e3dd, 0x00adaaea1c96cc4b, 0x004d6f1ab5d3f3aa,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007897785bb509b9, 0x0094564d06af056a, 0x00955800b9791332, 0x006bb268c4235dc7,
                    0x00d28c5ab66d9e71, 0x0001cb7509b89df0, 0x00c25977efc8ca57, 0x00354efa7ced8a92,
                ]),
            },
            // 8·256^31·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002bc9d49b76f719, 0x0071c48b8689b573, 0x004bc37b328dd788, 0x00fde8abe362ac80,
                    0x0062e1317c1e1028, 0x0012dc9a12c30db0, 0x00a783ce909505a7, 0x00f5157b7a07c05b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a3242388bd823e, 0x00c9f59d52140e22, 0x00369c6394eab2ff, 0x00d7c74f1741d23b,
                    0x009f7cd7835fd084, 0x00989e09fecb4aed, 0x0076b645881d853d, 0x0040091614a80bb2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0061a26283016678, 0x00f5d6370f902b06, 0x00a4942e32d480ab, 0x00160198a3a72dff,
                    0x007fa5497ded2203, 0x00813535bd16419b, 0x001738efba3c07c3, 0x001ad2b5644d8326,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^32·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009ee7a5a342a69b, 0x003ac401db582697, 0x001b0c5aa9f7d59a, 0x00d32865d36fd021,
                    0x00adcc26585b2fa4, 0x00f076a8ea37cdf1, 0x00c02f8ebcbadfed, 0x002e38e634a1e011,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00286194d93db7ff, 0x00975f6fce5b8d46, 0x00d868b1d2c7fb33, 0x00b468c76e22039e,
                    0x0038db07b021fd2d, 0x00d25727968206b1, 0x007d6fe31a9d72b7, 0x0017229b168b9872,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0045775082349c04, 0x007da55775f014b1, 0x0020bb7b8b49fa18, 0x005aad5af642d9d1,
                    0x0032e86fd82766c1, 0x0011465d1c5f0a03, 0x00b4b70b83a12da2, 0x008aa8e12c3499f2,
                ]),
            },
            // 2·256^32·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000a43f7d9f09ee1, 0x006ec7aa1f790698, 0x00624e33b1edc5d3, 0x005d18ff7f3541c5,
                    0x0042298513d1f346, 0x00b52625ad22060e, 0x00a7ffc67929f33d, 0x0096c50bed600d69,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007e0dfc764bf24b, 0x0088a9845ce1d8af, 0x000c8537daf3c557, 0x000ef6aad85e9cbf,
                    0x0096eaf6f3fdd9ab, 0x004738e7559f18e2, 0x005af9aa3510535d, 0x0085f5f735beb6e2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009801956f9bcd47, 0x00840fc3b68fc386, 0x00e9df15aac8b79f, 0x0004153ee725c46a,
                    0x00dc8e7c34bf9f14, 0x002f3af04cbe5dc2, 0x005ff96101c4cf75, 0x00c7b092063dca1c,
                ]),
            },
            // 3·256^32·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007ecf9bbc4423af, 0x00a53544a74749c4, 0x00f373b8039d12de, 0x00ae8a590a869b83,
                    0x00d038056fde9e3f, 0x0094463e6ae0b648, 0x00cd558b0cf9cd33, 0x0046c09cbb859465,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008564dacd5c4cd2, 0x00b78bd0a0b0e333, 0x00c1742d9b4a895e, 0x00433ec7914f7554,
                    0x0018c49251a9450c, 0x001e43956dc9837e, 0x002e388b18782b85, 0x0069c2af4b855226,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009357cb08e9c406, 0x0012e1c7e9f2d042, 0x00f7ccdb7b3ae726, 0x0009445c04257cf2,
                    0x001d80a001b99942, 0x00b08ce4814fea31, 0x00dc3cf2ae4cfaf0, 0x00ca67c218f66c97,
                ]),
            },
            // 4·256^32·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005f137eec732933, 0x00e874c4bd316ec7, 0x0090464d7b30bbfc, 0x00bd6412b83fb177,
                    0x000fcfdbb7aaccb1, 0x00df1e7e6a73543a, 0x0090ea4918523490, 0x00c1867b7e009ca0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002cec0fda31bacf, 0x00d0b70130d95e67, 0x00347c851d73abed, 0x00d55cc337feb90d,
                    0x00f4233b623dbf96, 0x00306ed96866c92c, 0x00a242c7f674ced5, 0x003cdd6c0c2ed126,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0090c49650936acd, 0x0096fbc05928f556, 0x0062a304dcc4d758, 0x00fc434bb71e2b8a,
                    0x005b6e1ffcdaf7f5, 0x00527dae9d926a90, 0x004f567485e3ab90, 0x00d0873b3e44f097,
                ]),
            },
            // 5·256^32·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a9ad82247b4614, 0x00c6abf33bd0a3e3, 0x001054f699534390, 0x0093c3ef2c353c82,
                    0x009f7611f7203f84, 0x00e29a9b9087e4db, 0x00a48e738003b1b2, 0x00adec476e8c4390,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000452bedd157480, 0x007c0e95d740c800, 0x00bc91090b1c6949, 0x00ea5dcb921aa537,
                    0x0057fa27d6ba718a, 0x00b80b41903ac1df, 0x00edf331ea422f16, 0x000d7c1cba8f6271,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006b713cbf179859, 0x0050d065199d4b51, 0x0081704164516139, 0x003fa11e0ab0494a,
                    0x00e4a13e4b0bb294, 0x00d6dbece51adbf8, 0x00afc36bb527ab49, 0x00301e9c424d0dac,
                ]),
            },
            // 6·256^32·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c2e78580539a7c, 0x006f504530b36780, 0x00b0724c39216751, 0x0080881613d6b22b,
                    0x00d8e6c80a65c014, 0x002fd8a352990497, 0x00f0542af38c331f, 0x0037901ef6d6519f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005856bfe169e960, 0x00786da0dacfa68b, 0x0049525b63b0b868, 0x001b708607d0c2f3,
                    0x0048e3c1ebc56291, 0x004edc7fdfee9792, 0x0044a1a750be85c9, 0x0092d053606c47fa,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000d9960aeef8cf4, 0x00542861f3de9d0b, 0x00a502e9fc68d79d, 0x005ee2ab943a8e3d,
                    0x0085368e6720b3bf, 0x006052de82c05532, 0x00e14147572b67ea, 0x007f64f700ef1aea,
                ]),
            },
            // 7·256^32·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000a355af3f43fa9, 0x00a718feeab59933, 0x00448dec17afc36d, 0x00847a5add5cc647,
                    0x00c38aa61f22e3c4, 0x00d3cfc024422a28, 0x0071d0a8c5fc072c, 0x0010184e9574489d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00bdf50fe5176f4a, 0x006d779d3e2ec7b1, 0x0099ac146cb06718, 0x00081eea748bbf4f,
                    0x009cf87c0719a7c1, 0x00a34305253abcfc, 0x0021ccda4783f409, 0x00697e91f10c740e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0071ecfd86bf8db3, 0x00b992e351095b81, 0x00aebc54c9bb3adf, 0x0027458342d2710c,
                    0x002fa87e66c59309, 0x002045f4e2f60713, 0x00e972c3cc9d1ab8, 0x009e9d6d6a553647,
                ]),
            },
            // 8·256^32·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e0795f6414f9a0, 0x004e361d29a41ad0, 0x0005b8805d0a276e, 0x00831703d5e0e102,
                    0x00a8a5b9acc25063, 0x0040ca26f5fe338d, 0x00f6b04dffdb704f, 0x0019ca8d86f0bea3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007b3f3a567016f6, 0x00fb066f5d5313ab, 0x0066c236f0a735e8, 0x002ad8a9e975c00a,
                    0x00d7e1e24cdaf79e, 0x003331edd6093980, 0x00ccc90f5d196bf2, 0x007fa4554b524c60,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005caa9b90dae8bb, 0x0052c6c97e276d80, 0x00e60ffdc181b8a0, 0x005f2b493f8a6bd6,
                    0x004e02616d25d6dd, 0x002b161122f79002, 0x00ff2f714a814a1e, 0x009fd494ad9b9004,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^33·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001dbdf16ab3eb09, 0x004ab54c6a3cea06, 0x00c1d2b9e536fe33, 0x002fa5b7b5c566ab,
                    0x00882350f316d49b, 0x0034e7cb213c9966, 0x002f2ab7c46eb894, 0x009581cc9d38fd61,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0099f10c1911b9e4, 0x0097d8969c7693a4, 0x00c4c727ccea81dd, 0x0010eca37d80d4d7,
                    0x00aa431a379c565c, 0x0012c9c6c0af561f, 0x00f2db1084d8e05f, 0x00a07752e23e8b88,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007d879416e889ed, 0x0054c592a8f9a7f4, 0x00af225573864bc6, 0x00abd44342c38b54,
                    0x00c16621c3253779, 0x00017f6ff36634ad, 0x00471e6d47818191, 0x00c3d4ab849d6399,
                ]),
            },
            // 2·256^33·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bb328c144a2e53, 0x001147ed99c98021, 0x00f223c201895726, 0x0083182292b6534e,
                    0x007088050b1294e6, 0x000dce4db9e5bdbf, 0x00cb4e2811019f59, 0x0099b6d56752e1e3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009f09bcb3e94174, 0x00feaa3f686e24bf, 0x0042dd5aaa60694a, 0x00b544670a95ea73,
                    0x002e37814966be69, 0x004b3c4905de3167, 0x00293e6cea458f81, 0x00fdb9064cbc6daf,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0022719638267ca0, 0x0057b1041db00487, 0x00bcbe1a02850ec0, 0x00878f91a6fd45ee,
                    0x009412a62e92f745, 0x00d322912808fa1e, 0x007041d03b4c5ce4, 0x007ef766fb62db91,
                ]),
            },
            // 3·256^33·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a138b3defcbfd6, 0x007de3079ff31ebb, 0x006520651701ed40, 0x00d9bab86bd760c4,
                    0x000626cc8b68f524, 0x00ce980f43e45eed, 0x00dea7b25c9d9db2, 0x00c1563270770111,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b12427698ddd78, 0x0048eb5070201cc3, 0x008d0f78bd090521, 0x00663808565c9d1b,
                    0x00151f78118ae595, 0x0087947bb7636b28, 0x00dbecb5eb2ccd4d, 0x00e6972ca61995e2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b4f3de659c0508, 0x0015e2fb12e86f07, 0x00f80b552e3ff415, 0x001f7594c01aa34d,
                    0x006ea7bc054b4604, 0x004cf4ff0c41991d, 0x0012ab211ff4530f, 0x00cee11b16ee03d0,
                ]),
            },
            // 4·256^33·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00dd70550d4cbffe, 0x006b0a24c7fe2da2, 0x00a3d8c3e783f9cd, 0x00ceeaa914ca263d,
                    0x00aafcd27656ea0e, 0x004c5f88c6f03c0c, 0x00a411c0ae6278a9, 0x00baaf1d9c07ead1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0007c5631f10eb02, 0x00d74926847ad0a7, 0x00a754461d87082e, 0x00870f6df8edfb0d,
                    0x0072eb506b69b302, 0x0025f95b3f8b0d1c, 0x00b264a7063b899b, 0x002cd6e908eb4c96,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b6bee16648fba0, 0x00206e7f379606d5, 0x00b4fb39c255d3bb, 0x006dc18fe7228b21,
                    0x007be60234a4acd8, 0x00a4f306ff096bce, 0x0027c7808abbbb55, 0x005f20313819e7a0,
                ]),
            },
            // 5·256^33·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002599999c818851, 0x0096c62ffe4f8abb, 0x00bcf27ffd11f14e, 0x006392589f5ac94e,
                    0x00a2236da9a3e58f, 0x00bacca6d0045e74, 0x000023d1d24cc81d, 0x00f774a80a661265,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00fe97cc68a6bffc, 0x00956e6fba9fef64, 0x00ef96da1771863e, 0x001adc26ec4c7338,
                    0x00a2cdcde3bd91dc, 0x0040d641fa35a632, 0x00746aecebb917d9, 0x008783627ccd5994,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a7d427865d8c0e, 0x00f0b2823fe88c7e, 0x007c204cdc99139d, 0x00575fad9b95444b,
                    0x0001ac177c0821db, 0x006b2529a0bfcdeb, 0x00287daaae23fa5b, 0x008a6670903e8d84,
                ]),
            },
            // 6·256^33·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0007a794c018cdb1, 0x000d303f1f4faf0a, 0x00517aeac49b777f, 0x006131579924ce85,
                    0x0033f0e458ee0702, 0x00ef9b6cd37c20a6, 0x00426ac2c3bb49e7, 0x00950a7f5faaa910,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00768ba377935cb6, 0x00ee5ad0f77949f8, 0x002a46dda0ce9573, 0x0094e314c299ff32,
                    0x00966c356ca9953b, 0x0051c4607ee02682, 0x00ce5e3f48d88fb3, 0x004cc0085a302ab6,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0037310f1b39e33b, 0x00111d79652bea74, 0x005a508c6d5fa9fd, 0x0035c3c4cc4eb6e6,
                    0x007da85a9f423bb9, 0x004ea6182925435b, 0x00d849b2681922aa, 0x004cd7dbd08cd877,
                ]),
            },
            // 7·256^33·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f5188163e13d6b, 0x001612894245a3f4, 0x00a6877e485fa713, 0x00843e43d96b2ebc,
                    0x0022cb6366eccbe9, 0x002b4c6e1f2e51db, 0x0081caf22c82a061, 0x005dd5153f18ae3a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d972cf19576dd1, 0x009d0c6fb5baa102, 0x00946b892b7def96, 0x00a9e4714c2dae8b,
                    0x00e590f80cd85cd8, 0x00ed341b07f6a2cd, 0x00dc6838cc87f2d7, 0x00477fcad829be6a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d99ad086b6471d, 0x005667778088c940, 0x009ef9ace1517e46, 0x00baad7d88056bff,
                    0x00cecce837983837, 0x0000efeee5f13897, 0x007e23541c90c120, 0x004a66f804d5c833,
                ]),
            },
            // 8·256^33·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d021a25bf45549, 0x00689663fae83d8e, 0x008060e43bc40ce8, 0x007fab661c61a676,
                    0x0054e54581574afe, 0x00eaa21661f53b0e, 0x002f1257f792be12, 0x009561f14e884538,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c6ec7c2059121f, 0x009c7875e9bc34d4, 0x00996e61ff8e2278, 0x00bcf5a4a92a2f1d,
                    0x001b2a51d6af74ce, 0x0066bab4ef904544, 0x0079b845d2d9080a, 0x0007b9f4794e8f3a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003694de5e681ae7, 0x007f18120f1a7fba, 0x005dd94065023aa8, 0x00519685bf50fd6d,
                    0x0085ce737ccb402b, 0x00fd868ac4c2b864, 0x00ab3958f53a4253, 0x0028d622219aa36c,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^34·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e2882af6f90659, 0x002b84ed63de46e1, 0x00f703125320d70f, 0x000f6ec5c5018f56,
                    0x000c0138adc5fbf6, 0x00b9de6f7bb3c73e, 0x00d25e8889a477d9, 0x000c2e0d99823721,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0059092932e0ac9a, 0x00cebedd70f869ec, 0x002d1bcc470b0d88, 0x0038b49654ca73ff,
                    0x000ec5c509351caf, 0x005f3b74de25735f, 0x00099ef5a40f9c91, 0x0088844fb820769a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ed6ddef3e1bfd8, 0x0054f0cee54e770d, 0x00bcff76d1ce30b4, 0x00ca0060d91098af,
                    0x00450bd25da7be83, 0x009399786147c0fb, 0x009abd69ccf74f9e, 0x00b09a369f589a84,
                ]),
            },
            // 2·256^34·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d156be35b54405, 0x0016db176f1c19cd, 0x00dbad6abeef7a80, 0x009783cfcda970e3,
                    0x001583c936b955af, 0x0026010b638a6450, 0x005b16a37dcebfe6, 0x00792fb52ac0f318,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e09816f625ec1d, 0x00a64eda79c23037, 0x00200613195b5e49, 0x0016b6e1e5b2bc33,
                    0x00a706d7b5a32ba8, 0x00f452a6f1f4ed7d, 0x001a2e8648b21073, 0x00be0baceacb627a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0090365880a76c4f, 0x0006caa7c3c9d313, 0x0097618c41b5d82b, 0x00ca2ac7f09e6566,
                    0x0020d8ac18469cc5, 0x0030b3460b3646c0, 0x008e9b1ddcbe4730, 0x002b0b27fd7e92d4,
                ]),
            },
            // 3·256^34·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001b501f499f86cf, 0x00679836cf7e2c7c, 0x0086e3c801f8470d, 0x0013cbd2ea252804,
                    0x00c5b865a7879662, 0x004f7aa433cdd8a7, 0x009a3c46da45e4e9, 0x0017f5d4d6e64b84,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0039a66a34a52d8c, 0x00e0413893cd37b8, 0x009844b5fd49d68a, 0x0061e3c932fc2f86,
                    0x00353cd1e8cda941, 0x005635c9b58bc0eb, 0x0039cbd8c51a8810, 0x00b51bdf1c882f92,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0028513769380d7b, 0x00e0dbef681083fc, 0x0046a0e54bfd27e9, 0x00c3518292478328,
                    0x00428661e9010dc6, 0x006dbdcc754bd9ba, 0x004543437fc923bf, 0x00b5deb7d67ff10a,
                ]),
            },
            // 4·256^34·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005ec17a0a6e0677, 0x0050b08ebeffb2f0, 0x006f4a9202360655, 0x00b16f3dc2d3ea8e,
                    0x0004c86fbfe12968, 0x00d4d74393f3cd44, 0x003c0a7212a81a44, 0x00b3d15540133c06,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00aa22316e63ce6e, 0x0075c6965494f2f5, 0x00c62f06731a9ef5, 0x00d6008f943983a3,
                    0x0045d7d7d56b8184, 0x008abed9bdd99f17, 0x002313b0ed08c653, 0x00c27cc3ae8db961,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007fea87989416c1, 0x0080681f5e4ad358, 0x00bcb1494f8e75de, 0x00bef2f56949e105,
                    0x007fce26c4547510, 0x00a696acbc9d6ed2, 0x00fe6f222e374f65, 0x00f1a8e8e8dd59de,
                ]),
            },
            // 5·256^34·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0039333a6004edf7, 0x00676a75cf2a96b1, 0x00b5bbaeca0b5a7f, 0x007e0170919688a8,
                    0x0036cd8a3a92faac, 0x000867f8b412ac97, 0x009bb40ebc4e1be1, 0x00ca52812025d48d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f768efcd09eb24, 0x002df911c4e51057, 0x0072497abcb9240a, 0x00d7ac8876d8fab3,
                    0x00d6eb71dcc9c1e5, 0x0066f0c7a43b5e04, 0x000dfbabbce292b7, 0x00687ff6ab9186ae,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0084aee312bf87e2, 0x007235df44568334, 0x0049bc65c2249e54, 0x0038ee0b33f929ab,
                    0x00004bbeab1fd7f0, 0x006f9ff9fa90dfcd, 0x00ddf738b914a358, 0x001d238240aba45e,
                ]),
            },
            // 6·256^34·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003d74aae3796742, 0x0078740d827b8b66, 0x007b541ab64e71cf, 0x00a65e4f52d0d305,
                    0x00ca6c0e3152a9f9, 0x00132760fa16327a, 0x00683c627f85096b, 0x0062ae5bc56e5c0c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f96d84a75ea79d, 0x0060c244e738f3c8, 0x00d2163c4cee7863, 0x00cd942fe7760aa1,
                    0x00ac5f2cf51bf32d, 0x0055ea808b7dfa11, 0x006d88f0daa1f8e9, 0x005d5fdb451b7aa5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d2cf298fcdea88, 0x00e2a05cbb18ee10, 0x00f1c25ba993061f, 0x00991178660f0b35,
                    0x0064ff3f565c4490, 0x00d5d3505211ebf9, 0x0043cbd6af90c1bb, 0x00cb32e19df25109,
                ]),
            },
            // 7·256^34·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000d0edd6873ada2, 0x00efd86bb2740989, 0x0052c39bbc649f04, 0x00f387b8ca4c34e3,
                    0x00cff7ac6387a048, 0x000269bb68703acd, 0x00be03eb79942874, 0x007b7c6f1d61bf3a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005e5b41a4e423f5, 0x000c55627c4c3597, 0x00b6aed17820b580, 0x00c9c2317d1c22d1,
                    0x00c4d12979c75d39, 0x00f8df24682aa347, 0x00d9096656cc4ab5, 0x0021930e4469d8ba,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d31f9fde203e7f, 0x0099278e60380b79, 0x003cc292f18e6e5f, 0x0082406ea6e37d44,
                    0x004ded8c1299a915, 0x0031b7fa0223b421, 0x00b00bd0815f8f93, 0x00b38c14e3b8434f,
                ]),
            },
            // 8·256^34·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009ddd4ad518e9a1, 0x00b7ebf1f4ecd6d9, 0x00547c7cfe3ef84e, 0x007d064ad6083c01,
                    0x00061f6e133ee133, 0x000ef2e10aa087b4, 0x00716aa1fc82c33c, 0x00fa09e40476b3b5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002e42334433cda7, 0x00aa1cd702dc4a1e, 0x0018dc800344d603, 0x0074fbb939ed10e5,
                    0x008f7ae2b7196242, 0x00285ea7ecc31c7e, 0x0039d920353ae664, 0x001e13d9249cfb8b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000b05138daa29dd, 0x003eb67046bd067d, 0x00dd3094cc5a1257, 0x00c8607fe1b630d1,
                    0x001e8c45ca0e00a9, 0x007994527263fbe9, 0x000df98eebcb6918, 0x00b8fb4ab71b1696,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^35·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007db73b456b3387, 0x00048857943d850e, 0x00c3b0e3d469a952, 0x009f9b681296a077,
                    0x00398e71890de445, 0x00975cbdfa32d4b0, 0x00e131c57f78dd4b, 0x00bc08c3b799239e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f24fedca48278a, 0x00e7f214e4b539a5, 0x00a43ba47334650a, 0x00934632c7712525,
                    0x00ea7d9bfed50f5a, 0x009f4d9160e0ba71, 0x00e3a646bbee623c, 0x00ae4fab9959bdbf,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0071c5d3af51fa6b, 0x0000051ff08b6c11, 0x00e52dde53a599b6, 0x0036f47e547f1394,
                    0x001ab45fe32df8c1, 0x004a7bcaa27d7f37, 0x008a1c333b3acbe1, 0x003cb643a105f48b,
                ]),
            },
            // 2·256^35·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0081525d2161bcdb, 0x00c0a44ff68788c5, 0x00dee21137e7121a, 0x00d5370f303eb288,
                    0x007d7c9963c40e82, 0x00d8e501b85e8708, 0x00180ead3f1ab9fa, 0x0052995a00493929,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ad7f4b6df12db3, 0x00c6914438e38751, 0x0058a70c076b583b, 0x0028ca7539489769,
                    0x001a8fe71c51406c, 0x002215da4d0927c4, 0x008bc69591567388, 0x000aa83e1c62ce6c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004a74dccc75e54b, 0x001bf09e77052383, 0x0032156262d740b2, 0x00831c4b36e5aa94,
                    0x005d8d285fc28d9a, 0x00f0b5ddbfed9189, 0x00bec65198786456, 0x00ab6b3ff1e0f555,
                ]),
            },
            // 3·256^35·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0052407a042e6f2d, 0x00417bb7e50533f4, 0x0079517949bd2796, 0x0095a7cd7dffaf16,
                    0x0025475ac62def45, 0x005d76363d50ff5d, 0x006a08b8ca036ff6, 0x00d144a2c5aff3e7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002d9cf21c8f5b6a, 0x004a5a4fc51a12d1, 0x00f2749aa8450626, 0x00bdcb200c5284ff,
                    0x00910a25646e7212, 0x007bd130db00b590, 0x00c64c7c33e0d23d, 0x00101e31ace06e91,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009d0d3506e8fc3b, 0x002b89f541affd8b, 0x00c60beccb67e4f5, 0x00323529a25f5785,
                    0x00686a7efb62de13, 0x00c3669ef55e3a80, 0x0049e821376bf92e, 0x00e75d36ebc63e05,
                ]),
            },
            // 4·256^35·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ebb258c4828973, 0x008415b66987d00b, 0x00ea8e302d2ef732, 0x00df291e3b175169,
                    0x009905a1f99401d4, 0x008bc2262283cae3, 0x001fcd4e0c8a56c7, 0x00010e9132a10052,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00667fefe06c0ded, 0x00490fdbb8791c46, 0x0004b0284c7a9d7d, 0x00c5637c1b2d6a26,
                    0x00bf1257f07b28a0, 0x00bb490db53ad788, 0x00b3b7e487b35e81, 0x000bbf7a5b0fedb4,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00050acfba612f3e, 0x008a155b0f5d0702, 0x00581791a9de44f1, 0x00755e7f339a06bf,
                    0x00fa0a0111d7f539, 0x00058543000ab836, 0x00b6e9eb24a72a93, 0x001bbe07c8bd7d56,
                ]),
            },
            // 5·256^35·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000164d4e3e41be8, 0x005552a961f489cf, 0x00db008691112b47, 0x00de9a6b938bf1f6,
                    0x006f35d69b3c2d08, 0x0003ed826de3fc49, 0x00289c8a265b10d9, 0x00d03668b9db5d2c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ae1bb6a09217c8, 0x00fa540c2d47d613, 0x00bdd515a5545658, 0x0081ece5822d7b6b,
                    0x0084d9bb407ef414, 0x00dd94292354d281, 0x00b3ec71e4f4003b, 0x00496c354b8a1776,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0083006b051416ab, 0x00adb5bd1cfd7fcd, 0x0013c4e51eb7331d, 0x009169a6e1b159fb,
                    0x0071d967aa3b5ee3, 0x002d9c0b63d727d6, 0x00ba5dc161a7ef66, 0x00919767173fe01c,
                ]),
            },
            // 6·256^35·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0046dfaef70b1c21, 0x0014cd7ff9b099ae, 0x0032dc406e1f1c29, 0x0064a25dc3a7b957,
                    0x00d2134bc9219fc6, 0x004d89cd4178a1db, 0x00ac94aa55a18f6e, 0x00ee22d37481f04c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d21966fc541496, 0x00d1c2a12be01cc5, 0x00a8e7252f47a120, 0x009bd7711c497cf4,
                    0x00719976909db0ab, 0x00657a7a7bcd03be, 0x00c7f5402df0bb58, 0x00d6b15bc2b43645,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0062f9a339d92a7d, 0x007f49203212b263, 0x00fa406cca3e2407, 0x00c7c0655ac52227,
                    0x00b2cb8943bb214c, 0x009dd3ed9728dbb4, 0x009ec18b7caa18bd, 0x00632270342a474e,
                ]),
            },
            // 7·256^35·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005d26ae670c7a29, 0x00206ee762655faa, 0x002fb67d44fca8a3, 0x008a925ec458db1a,
                    0x0050ceaa8737c3d2, 0x00d5db322be886af, 0x0037776f32300719, 0x002fea13e243abe9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007d1041bcc69a80, 0x00b95956e61732c4, 0x00bc27305e3f153c, 0x007ccdf6ce09c24f,
                    0x008bdcaf85054116, 0x00aa0a776e74f6ac, 0x001c7d4fb66cd20a, 0x00743637a1182d7c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ce62cfdb55191b, 0x006ececd662d5277, 0x00bc176d8b14ce78, 0x008298d2b7efed1b,
                    0x00d9168af165575a, 0x007bf4ecf4561690, 0x008263db58fd051e, 0x004016e615413bc3,
                ]),
            },
            // 8·256^35·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a0ce6717d44946, 0x001165007424070e, 0x00cb9191461db8c3, 0x00a5fedc6e6c8e99,
                    0x00cdbf2e46590d8b, 0x0086b7bf88cb7a03, 0x000b2477fe1c097c, 0x000d54eb9fc7edb4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0084615793341dc6, 0x009dbceba3abdc80, 0x00c44299c04185fe, 0x004f484a8e8b297b,
                    0x0011fe5ddd4fd1b6, 0x00d7c74089cfcf9e, 0x00ce0cc6e6328ad6, 0x008dfb53bccc5f7b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00baa28bd47c609b, 0x00a3bd689883e3e8, 0x00a1d8f8a7ddcee4, 0x0086d1af9de0a249,
                    0x0001149a0a8a373b, 0x00751781ed429ca1, 0x00c36a0e8d72a28f, 0x004625a7015762fc,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^36·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e5b7f732047a71, 0x00de4a98555237e4, 0x00140960df2a44cf, 0x0094f011827db864,
                    0x00091662d72e3b13, 0x00004c0458fe2514, 0x0087c8bed725264c, 0x00093b5c64f94aa0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ba07565a111df5, 0x00c41fde23ba1cea, 0x00ea3c0767eecc02, 0x0055cd0857879468,
                    0x00e86bd25b06100e, 0x0063d159d5cdd0ef, 0x000b30a0b576c79d, 0x00e31872263492fb,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00faab065d5b4888, 0x00b772118d2170d4, 0x003c7725a8d1774e, 0x003764db562e9549,
                    0x008be4d600d8d9bd, 0x00a44d505e98a419, 0x00aaa48a90f71994, 0x007dfbaa32d4bef3,
                ]),
            },
            // 2·256^36·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0028c9d60f661c10, 0x0000a64b909a9591, 0x00c47d9e77d1330e, 0x00c63ab45258d5b4,
                    0x00af4e937e8679f8, 0x00df80076b35212b, 0x00d1b1b8434e3fb7, 0x008bbb44f9600949,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00328831b85ccbfb, 0x006261c0befbbad1, 0x004e3dca82ffebf9, 0x00ec37e8996dbf61,
                    0x000dc643a3aa2b80, 0x005de5e537b0c4d7, 0x006954736c4e492c, 0x004a64f9e11f0025,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00175832b35b39ec, 0x000c813bd2e12d05, 0x008fd2d05ece2bc2, 0x007ff67542048f3c,
                    0x006cdbb55ec3790b, 0x007318fce0e9dd45, 0x00fe518894a5a9c3, 0x006b195a1f4b75e5,
                ]),
            },
            // 3·256^36·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00aeddf598a26a8c, 0x00b74be1fe8e2aca, 0x0004fe6208fd7fe9, 0x0085805310f020e7,
                    0x00e117620dce1871, 0x00717412b968dc90, 0x00fc94a14e854fb9, 0x002c9381b98a82c9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00efef567c869b85, 0x00859579a6e44a05, 0x00d93b78c5b6e9e3, 0x0038f36ac74010fe,
                    0x00229ab437c147b6, 0x001dbe4dbc2480a6, 0x0069382eeaa4c8d2, 0x0080862c82e3a2e8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e5351c1f0934cb, 0x00acc3bc01c0da16, 0x008013c4358660ce, 0x00f8584f4b10380d,
                    0x002fd95b3d804e8f, 0x00f3c36dc839f77d, 0x0011b9c737839333, 0x008bf6b5ee99ecae,
                ]),
            },
            // 4·256^36·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002c091a4ced167a, 0x0037403c001e57ae, 0x005496dc08a55db4, 0x000ecf5e52bc6fe6,
                    0x00b12808df6f844a, 0x00150dd7acb0a80b, 0x00106482a8ac2de3, 0x0003a582906e8d5d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e1c859db2ee4b3, 0x00f0da183a9c8c6d, 0x00dbacb484206ac6, 0x00473914bf589aba,
                    0x00d367099a85d4d9, 0x003fc0f68e762af6, 0x00b8ee07758b55c5, 0x00d65ddd1e4b1be7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006a2598fd578241, 0x000edbe268582547, 0x0087ad62bf1456cb, 0x000e57c2f9b12af2,
                    0x0076fc8c7cc85026, 0x00fcb025e53276b0, 0x001aa322a6f30766, 0x00aecdc8b7a5ed29,
                ]),
            },
            // 5·256^36·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002ddf6c1fa3a30c, 0x001cca78284e209a, 0x00bf753e373765d7, 0x00af1f0ffe04c5ba,
                    0x001e1c1ef7fcee97, 0x006ceda4cd80bac9, 0x00c169481588308d, 0x004a267d504b8d70,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003c277858c35aa5, 0x00b7e90229c5b2f8, 0x00aea0f39c248436, 0x00e888284ed07183,
                    0x00d99b5bb78a1f55, 0x0069cc2e7cf6d3e6, 0x007fd28f1d439c41, 0x003088b192b901c2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004b1e478df39580, 0x004261df011b0c91, 0x00d7dd25fbe46805, 0x001df085067270cb,
                    0x006550c54e9a506d, 0x00b528a22131c1b9, 0x00a304abb237eaaf, 0x00def04137c85e68,
                ]),
            },
            // 6·256^36·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0081db88b9c62aa7, 0x00fa655191e6ce8d, 0x00bff84e8fa9cece, 0x00a4e605eb1b8a73,
                    0x00ba05c449f82a45, 0x0005e81c011fb6b7, 0x00eefa1277c0100c, 0x00c0c8de90b1bdfa,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e78c377121b527, 0x009420d4055a9a35, 0x0054753b6e8b1762, 0x002f33cd733d3ab1,
                    0x0008fbf0e6627501, 0x002f651bb3d209b9, 0x004fec8ccec6c142, 0x0073e4ffadab17dd,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ea15f0a49f5373, 0x00b764e1fb0144f6, 0x00544f07ce1465d6, 0x00c7033b19e73c4d,
                    0x00d2b29fc1726fb0, 0x00bd829a2464aed7, 0x0039dc8966deeb4c, 0x00d6eeb6d977dea0,
                ]),
            },
            // 7·256^36·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007148902d8d67d7, 0x008109ee0a7bcab8, 0x002e200d712d8de6, 0x00e640b68ffa0130,
                    0x00a159373baac42b, 0x0089d36815e35105, 0x00fef2c70bf3be1c, 0x003ff1248e85f64c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002b905ff3cd4921, 0x0087b3dbd4654332, 0x0018dfd2a7c10fba, 0x008ea42c6d998471,
                    0x0087795d39211473, 0x009e4cbc14f68c38, 0x006b8597e63a56e3, 0x0068dba8c7eba87b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005bc4a9c6cc1d00, 0x002010b6e9c9fb92, 0x00bfc32f6a5f8161, 0x0018a0b8120deb05,
                    0x00b474291608aaab, 0x002ffc1e98be327c, 0x00ded9ab614bdd76, 0x007b02d523b8a692,
                ]),
            },
            // 8·256^36·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e19177e6171a5f, 0x0099117a801e53c7, 0x0052374902147066, 0x0006772b198e6484,
                    0x00494fb26a758b54, 0x002aba02fd9c872b, 0x001a821ee9b08c80, 0x008205bfba78ad93,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dea228abc5c1bc, 0x001273352c2b9403, 0x00c5819514bbfbbc, 0x0066bd0ed121cee6,
                    0x00db3cc1ada28d7a, 0x00b871f9f51fa474, 0x004d13367c637372, 0x00017e37f140d2ab,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e2918dab8d6f4a, 0x0013f8e7c25d38fe, 0x0080a1be42e45384, 0x00ff29afb8f65032,
                    0x009dc4aecf76b8f9, 0x0077684c941ba4c3, 0x0026b7198d63e22e, 0x00e9f7355789ebfc,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^37·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e9700175e6f3a6, 0x00e01e97a10f3a7f, 0x004b00e1eeffe24d, 0x002d5cd71d6db220,
                    0x00d676ee2311711f, 0x0068182e4b3dd538, 0x003ac28c5fdf27bd, 0x00f15dabf6389af4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0007acf3419737ca, 0x00afc2dfc2d054af, 0x003ea0abc33c8169, 0x00485f00ba723fab,
                    0x0055c320f4433411, 0x00177aa2904cb96c, 0x002a8448111b8a74, 0x00fc17934b0e87dd,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00639244459745d2, 0x001b529e7db7dc41, 0x00a94ca7c8022e79, 0x0080001564960aeb,
                    0x0031357b52f28b80, 0x002ff1e5ac39c4e7, 0x00b66ef7fca8d67d, 0x00d3bf930e3469d9,
                ]),
            },
            // 2·256^37·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00325dc65be3ba8f, 0x000bd301a054a4fa, 0x0007fbdfd8ad26f3, 0x0008ddfe63b3bac8,
                    0x00dc8687dd0779d1, 0x002e0397ddb6a0a3, 0x00e0c42fbfa3263f, 0x007035548095462d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0086a9c9e97f9480, 0x0086cd7316d6ec35, 0x009c4b1cd6205396, 0x0070d8e1cb98d820,
                    0x001934f791f99b70, 0x0026111f24bab566, 0x000fea81120607b8, 0x007537cd4785306e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ba87307958fcf7, 0x00114184f8e0cbee, 0x00823e51fbb63cdd, 0x00a816447e250481,
                    0x009af261188a6611, 0x0071ecefcae51f90, 0x00dd151ba046c697, 0x00f727e7be80e09a,
                ]),
            },
            // 3·256^37·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005f30c2d1f7e73e, 0x00b52f485040fcef, 0x00f38645d96a3820, 0x001e8eb4fbbac44f,
                    0x003b13b6c2fbd1ca, 0x0019ccfece664fff, 0x0027b8cbd68b7b88, 0x00816810a152eae5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0020b78054bddb27, 0x00f66aeff8474178, 0x00e6414e1a88e3c2, 0x00c108f43d31b58b,
                    0x001ab2af90e8b3b6, 0x0051774574d296df, 0x00bef61458ff0ee3, 0x00b2ebcea76f276e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0032054994ae59f0, 0x0098ba436e0731a1, 0x00341c870085634f, 0x004416def7582ce1,
                    0x002e16c1bb106101, 0x007f88455e5fd1b3, 0x009a67e3ee9aec83, 0x00ee30f6581a2d4e,
                ]),
            },
            // 4·256^37·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0078f0fb6634ce1b, 0x00539723a68f9e0a, 0x00d98664d815741c, 0x0003f82cac1e374c,
                    0x004566e815ca1e41, 0x00eeea7a64343d16, 0x00e400474a3c0b7e, 0x007b692efa3d9125,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b42750e92f244f, 0x00a33d3667932278, 0x0011386948fcd227, 0x0031ceaecd1c8e05,
                    0x00ef1200a22965ee, 0x00d63aa9a71c3d14, 0x0051b6857843443d, 0x00d07b32a0bf2572,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006f5c5398511bae, 0x004aafaf9b480169, 0x001361c9cbe370ed, 0x00bfc66ed38bdd07,
                    0x00055f42b1c35ce8, 0x00720e7345485406, 0x0056c02d8a381d0d, 0x008a6479a4f85d7e,
                ]),
            },
            // 5·256^37·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f9a3989dbc5201, 0x00ad17a6576915fa, 0x00931678c930fe0a, 0x001d8c63542c1ee7,
                    0x00ca04733915f49d, 0x002831140e3f9ff3, 0x0082031f0110c759, 0x00c95658c64edbf0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003250ac0511deca, 0x004a028efea1ced7, 0x00f24c58783e9473, 0x00015445c9bddc82,
                    0x00e70e8c515995d8, 0x003fc62869cab22d, 0x00ac89fb62194cef, 0x00db5ac94d9dc97a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006e624969cfe3f6, 0x00033d38057e7953, 0x00c603ffdd68d148, 0x00287ecea30f8770,
                    0x00055b9de7b98a1c, 0x00b1a4e70b196f47, 0x000a9bef171d829b, 0x0018e1a949d6813c,
                ]),
            },
            // 6·256^37·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00cff3f4aa8b6be7, 0x005d7f753d7f00af, 0x0055486f4b438b7a, 0x00de146bf888833d,
                    0x002472d2fab01b7c, 0x00d3fa47c4ebe1d0, 0x00c797b4fcd17603, 0x00767f5b5bb746f9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00339fc75984b5bd, 0x00e774231b9859d0, 0x009f055ef4d75266, 0x00f64944328faaf0,
                    0x006b30a90e10c40e, 0x005139a57582b84d, 0x00f5029e9681d81f, 0x00d511eb2e529b2e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007702b008fe824b, 0x00751f1871eb519d, 0x0063d6917a94cf5e, 0x00f207a55fb833cc,
                    0x000c495a2e3a4627, 0x00350ef1de0eea20, 0x00a9e20a919cad40, 0x00b39099b4523922,
                ]),
            },
            // 7·256^37·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00df1230979938ed, 0x00c01dd74cce6e5e, 0x0030643a50d351d8, 0x00af9c08dcf04756,
                    0x00a8fee801d6cf36, 0x00b9d7d737f2bcd6, 0x00bd036cab995120, 0x009a0ff77837b41b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dc533b956c938b, 0x0083bb974e62905f, 0x004f17809f6b9e74, 0x001a3b6cd6e6cef2,
                    0x0040ea3146bf3df9, 0x003c834927e0181b, 0x00deeda252e122d9, 0x006f16bff0ff9e91,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0012ec7b9c23b8be, 0x006dfc50249766f3, 0x00f064b940c28731, 0x006bae9bbc81c6e4,
                    0x0069d6f53187fd15, 0x00448845e52c2d9f, 0x0067156df3fefc40, 0x00a0cbbb72296088,
                ]),
            },
            // 8·256^37·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006ab37f2c5b2515, 0x001c48546af2ce5f, 0x00778b52733895f2, 0x00d71310e6c6836c,
                    0x00061443def81e51, 0x001fad6c5e55522b, 0x00e0f2a87360efc7, 0x00710b388e2aaf9a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0009f9f21c1fdcdc, 0x003f456afe54f765, 0x005430dabf694b6a, 0x00b97f602680af9f,
                    0x001fbeb53ff55425, 0x006a57507de9d563, 0x0005756d5264df92, 0x000b6ec0d102783d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0008f9caa75da53c, 0x00d2ba107f026e08, 0x0052687449e8739a, 0x005f8ebf2cbb504c,
                    0x00540306a42611d4, 0x007bf9e2402ec158, 0x005953d88776b8b5, 0x00b460b7a44f77d8,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^38·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002eb560f1c51faf, 0x0043853235053ba9, 0x003645dab5124a1f, 0x00413c6b701f3202,
                    0x00cb02b05da82d36, 0x007be6b3e9496d74, 0x00eba7831a237559, 0x004c47563adde615,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006416822a69f8b3, 0x003a0d485c5abf2c, 0x0096ddeede30ce06, 0x0007b10af3f288e1,
                    0x00164cc4615add38, 0x0019f14d98d0e95f, 0x008e43ff57fe190a, 0x00d0d83bbc618fe5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005a7b2b84884cfa, 0x005c30b63bbe8278, 0x00ed8734f0023c15, 0x00264840fac19a2f,
                    0x006328f6925ce729, 0x001f0d6149b22d8b, 0x00167ca02f2be7f5, 0x00e1c38bb8c469c1,
                ]),
            },
            // 2·256^38·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004bb97b7c728285, 0x005600c5afdcc075, 0x000f16b8c541e3e2, 0x008a686d2f8f4297,
                    0x00928da5757404a1, 0x000a5cc75749383e, 0x0036aaaea16b6fb0, 0x007ebededb424591,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0047c463001e2f4f, 0x006c55c02d678259, 0x00f1764a91842f52, 0x008fc56d880c3506,
                    0x005235a0a210f1b6, 0x00c4c90fdd93dbb0, 0x00b5802b9580710a, 0x003cd2025a556728,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00fbd47354fa5a88, 0x003cfdc1fe433df8, 0x002e9650c7ebc6f2, 0x0031537c0609ed4f,
                    0x000eee8159f8201b, 0x00b04a8faab8c5ef, 0x003524c805f1f8dc, 0x0041727652735b15,
                ]),
            },
            // 3·256^38·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b275b2d1119bbf, 0x0039147153f7a2f9, 0x0071633b615d8386, 0x009ca99208dbaa40,
                    0x008a99d61c3948f6, 0x00b5e99d7d957b01, 0x00f1bb24c71bb7e4, 0x00f34396af9511a5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000bca01437c731f, 0x00dfaa51305fb10d, 0x00a75f629c40f1f6, 0x001727eb621a139e,
                    0x00ca2e2c702eb52c, 0x0051a490281641e6, 0x00fd858c7ef44ee5, 0x000823e3cb5f3256,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0021bf03e3da3fec, 0x00d61e6adbebff78, 0x0061ac8cb695580d, 0x00fe4ae8fadc6cde,
                    0x0045b258baf6058b, 0x00454a49aa140cdd, 0x0093e9ac3fbc5261, 0x00900cc67e593bd2,
                ]),
            },
            // 4·256^38·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d313ea879fff4f, 0x00465118b7bcf219, 0x00b318360faffd2e, 0x00efb1935eb24433,
                    0x00952c62aebcaddf, 0x0046337958f01e9e, 0x006f24357c3bf14c, 0x00b58f2b67301845,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f3e651a86df2ea, 0x003dd79f560da186, 0x00fa79391fa75299, 0x005a3d3887976d79,
                    0x00c297537c3846ba, 0x0025f1701318679b, 0x0001affc0641d7da, 0x00a71e970b49e144,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0037eb9aab240235, 0x004560fe2c9450e3, 0x00ddb8df6bad7cf0, 0x0027e53fe262556c,
                    0x008893244ff13fd0, 0x00478fe42d3a9f31, 0x00fc96055d8259dc, 0x001a57cc218daf43,
                ]),
            },
            // 5·256^38·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f0ebeadae8f2bb, 0x00dd2e735f67fb95, 0x00f81c77541ab420, 0x0012f10f82e6522d,
                    0x00c082097a681639, 0x003e8c481e684d4b, 0x009afeb629418eb8, 0x0056a10322181dce,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000932b75b245e7c, 0x006a3ad4fe0b1935, 0x00c3709a4bf930de, 0x0038f249e41bb5ef,
                    0x0021914955aeb062, 0x00f4623b66390780, 0x00b1ec28262d7163, 0x00ae7a520e6d9f2c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c8656a87dec788, 0x00a36d9ce755ba47, 0x00d759eb2f065d85, 0x004d053f475f3ffe,
                    0x0012ca5edf6df33d, 0x00d15ea2f22c97dd, 0x002cce8439e0cf49, 0x009ab293f96cefbe,
                ]),
            },
            // 6·256^38·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a08420e41da9e4, 0x007d98143d634c00, 0x00ed56abcf2e37fe, 0x005c637a6351fdcc,
                    0x006540f0b61721d6, 0x004120eb8c3de9c6, 0x00c6b7bbd12a64fb, 0x00ec4c2ab47f09ad,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009d13087d229680, 0x00e108b9447a325f, 0x009ce7fcf2820656, 0x0051ddb7d22d66e6,
                    0x003600c8c677613f, 0x002644615a94d77e, 0x00f68e108b77ebfa, 0x002772bf15ea310a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002f75262d562c34, 0x0055cb181a06ea54, 0x000156776fbd86c5, 0x00ebf0a0c26b69c3,
                    0x006c60bd64f9ffd0, 0x00eb75aed11e29b8, 0x007a4335dcd5e2ae, 0x00a92aec3f30d37a,
                ]),
            },
            // 7·256^38·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ed558935e9d6f9, 0x001255f8162eed02, 0x005faf15c3859f70, 0x0001545b1fa73baf,
                    0x009ddf9fe9d1d45e, 0x0069354315e68e8b, 0x004ddd8f1befd03d, 0x00975e9174c033bf,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000cb21845ad731c, 0x00bb6b8581e253e2, 0x00939edc9e153e35, 0x0070e782a4225f13,
                    0x005a777526d40e42, 0x007ccc034a32d4bf, 0x0079feab7ae05800, 0x0031696c1ae4cb88,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ede611cd8e87f1, 0x00d1827e4b29b6ac, 0x00d89819097fcc79, 0x00b8ccf4df774497,
                    0x0044e2368b30dd15, 0x0035f1bafa639161, 0x004c869574aa674b, 0x0017e863b7a9542b,
                ]),
            },
            // 8·256^38·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004a1a4a79f40775, 0x0099b0f203a5f1b8, 0x00cef8d01e615f1a, 0x0061af296ca038a5,
                    0x00cace2c27d0cc70, 0x00d804f8d7c5e6b2, 0x005cbd796a2156e8, 0x00b15f5b2cbaeddb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000bcd0a00ea6ce4, 0x006e0622325a26ae, 0x0069cec8206d4e79, 0x00e7aebbab99fabc,
                    0x0062d991f5cf1f6f, 0x00f8dadc96ad0bca, 0x004db8e0052a3e4b, 0x001590590a176483,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0053500c0b166408, 0x001995d930c7e010, 0x001380d3002f26fa, 0x00b9e15c3b2678ca,
                    0x00e8b4b2a9e919e6, 0x002003ebe8b6f1bf, 0x0010506622815ccc, 0x0030f7b3b42d3f01,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^39·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006886e0ca6270e2, 0x00ad55883e8742cd, 0x007ccaa77329dcb8, 0x0071261274ab10fc,
                    0x0047c448822c6a64, 0x0058ad35591ef638, 0x0051a2065299f4dc, 0x00d980acc1be038f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00206d19eed8d53c, 0x0069bad1c8f09612, 0x0034f44db43692a0, 0x00566f4268d1e253,
                    0x00578d22f985d4af, 0x00d23af081fabf08, 0x001cdb37755679d2, 0x00688e4a8633af0d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c9d97cb1e95522, 0x001f946e1f3cc5ff, 0x005b943b44ae8f85, 0x00a466100390cb31,
                    0x00685b7eecfdd83d, 0x0054e6eccb706407, 0x0087135727c70f24, 0x00e273a31ad59455,
                ]),
            },
            // 2·256^39·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007bd6fce4c07331, 0x007d5117f50e1dc0, 0x00ac72a94efc6bb7, 0x00bbaacbe6c7f49e,
                    0x00c99e06700f4682, 0x000e3f9d504be257, 0x00a3b49d7f2948f0, 0x00e9fa01e82d5a56,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b5a0b38598e28e, 0x003a29783df48a5c, 0x00d768deb7f61f30, 0x00834ac36a2d3f73,
                    0x00e2219422d8cca0, 0x00ae00cecbf394b5, 0x003abb83d53950e0, 0x00c06bb63db2a971,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005825290367cffa, 0x00103388f54c4000, 0x008346dcce0673aa, 0x00909a5ed7770776,
                    0x00db38269e18ddde, 0x004c687a940bf20f, 0x00e521feb2e33241, 0x0031242a06407eff,
                ]),
            },
            // 3·256^39·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003c6dae18f4e918, 0x00a14bd2ddd29efc, 0x001c25807e343c89, 0x006aa3828ac04658,
                    0x00f5330fd8318c0b, 0x00c6ca4e291b774e, 0x005d93c4eb26cc03, 0x00946a561e96f7e9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d2ec37a473a7e9, 0x0060655796419274, 0x00b01ca93f1259ff, 0x00c60439eda94a37,
                    0x002cb87a9f054c7d, 0x000d65e3d967911f, 0x004cbc4118c51352, 0x00e1b6ef2c04dcca,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0042f98e4329a5c6, 0x008c6a1ec278d41e, 0x00ae6e08283cb088, 0x006e03a33062cd39,
                    0x006359d57c4f2d35, 0x004625a4453d1d7a, 0x001a0e7925ad0472, 0x003a104050e87c13,
                ]),
            },
            // 4·256^39·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b3f6b7a70b2fac, 0x00c3dd5f901e5135, 0x001c82830e0a53ef, 0x0067597aff2468aa,
                    0x00af74dae0494bd6, 0x00ca657f9ccfd588, 0x003e8d1c4a1ae957, 0x0016f3a427e67c28,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d1c628fc208eb3, 0x00dd3557d3ac092a, 0x00c0f9a8e62a98cd, 0x0011242d45b1f4fc,
                    0x00f71d6182772e1d, 0x00ab05ca3594b0eb, 0x00b2263fd891237f, 0x00085841564a1d0b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003c8337efad95c9, 0x00cd9a0b87d5350c, 0x00a80622e73ef0c3, 0x00579fb274a88314,
                    0x003cad92ceab50cb, 0x007b8d650948e102, 0x005caab73c08bf19, 0x00911710f9ea7c5b,
                ]),
            },
            // 5·256^39·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000d0dddd382460f, 0x00edb70d4beee705, 0x00bcd49441b919f0, 0x0017e3e224ced94d,
                    0x0053b9dad82adead, 0x007f297ae9db99aa, 0x001da45717a75d93, 0x004718a0036ee58b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003632761725021c, 0x0050c69447dd0e9b, 0x00b939bc0c0417c6, 0x000dd196e804efe1,
                    0x004939db1c5cf9da, 0x0040fd810d074ea0, 0x0089c212110f0c5f, 0x00c80200d49b910e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007e4b630e2f1b08, 0x00dd8a2ede80d82a, 0x0001302741e45eb8, 0x004983ad03a515d9,
                    0x009f54400d90fc4f, 0x0007feec6d52d20d, 0x004cfd18a25462a7, 0x006468ff42834cc4,
                ]),
            },
            // 6·256^39·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009947a0fe9b671b, 0x00c4e1f6668b379a, 0x00252e868bdaaef5, 0x001e6c8e48b66af1,
                    0x006723f69c694e87, 0x00c77e241859e81c, 0x00caf014f1a1f3c2, 0x00854a2da59638a5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000086512de5978a, 0x00aaca397c582b90, 0x00b8f34e79762499, 0x004b514597095dcd,
                    0x00e237aa6695b20b, 0x00cff7730685706e, 0x005214da605e4ab5, 0x00bb867743b01eb2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0049eef863cf24f6, 0x009f5bfa5231057c, 0x006e16577357a8fe, 0x00a4d1b926355e3b,
                    0x00901e2e4f17ce34, 0x00a10ca6d161c7e2, 0x00cd665242df8e56, 0x0015ce027e823788,
                ]),
            },
            // 7·256^39·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00979abe0e5c6005, 0x004c93963a03972b, 0x0061efc9eae1e0da, 0x00e15f43d0b562cb,
                    0x003920baae09c7c2, 0x0058d59039a5fdf3, 0x0067c0217120d2ba, 0x005471fc10f2671a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005d5975a604b4a6, 0x00c833a40e0286dc, 0x007728a021831328, 0x007fd8fb11dec817,
                    0x00204ae7bdbadf2d, 0x0038fd8eeca368c4, 0x00d0287407e8b07a, 0x000b8cfa04448bfe,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001db6f114f2c009, 0x006281d8c1ae8ee9, 0x00a505788f0f7285, 0x00505ece26c4c2ea,
                    0x00fca6a79978fb4e, 0x00aaf10f92c34a75, 0x00cca674b92241e3, 0x007fdc3d90fa272f,
                ]),
            },
            // 8·256^39·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0022f3e70f4ea158, 0x00bd13419756439f, 0x00f1e3e6dabebb50, 0x0023826a4c0dd4f2,
                    0x00f33670e09fd91d, 0x00d0453b1973dfb3, 0x00e6bd2104fc18f4, 0x00efa32dd244e129,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c5047352589aaf, 0x006147823ce8175b, 0x0025385150e366fb, 0x0035f0cb09fe02b5,
                    0x00ac37a4eb24ca46, 0x00ce2290e2518a0b, 0x004773c6ef7a322a, 0x0024d824f0b2754c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0052cc3b15b5bdf0, 0x001d8e281ab3f2c0, 0x006c4c37536cb07c, 0x005ee3f9b1ad88ff,
                    0x006c22a86c2a1ab3, 0x00ecd71e935126e3, 0x00a62df3fdc839ab, 0x00f5fe51e25d4856,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^40·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0002592b90ac7262, 0x003064e121e8da78, 0x00b471428d54b6b7, 0x006badced5ad8190,
                    0x009adaf621ead4ed, 0x00437518836f386b, 0x00e573df24d0e33b, 0x0018ade1196d47f2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00224cd304cce2be, 0x00d9d57131237b5e, 0x0057df008bca1687, 0x00ed5884a8b3794a,
                    0x00611a9e680696a1, 0x00ae2711dd066042, 0x00cc2d8891cbcbbb, 0x007dae60de1c11e9,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0019e535221b93ac, 0x009cc8c188231665, 0x000ec77c528199e0, 0x004ffdee4f80cf84,
                    0x002f97eddb02f100, 0x00937a0602a375e3, 0x00bad759266b0d56, 0x009020432c1a347e,
                ]),
            },
            // 2·256^40·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006389d06482e268, 0x005c9f6239c6c700, 0x0074d98cdf4b98c3, 0x00f9e79fa094e3bb,
                    0x0041d2d888282c74, 0x001325865d6fa841, 0x0007a775bd0c7f4f, 0x0060feb3dba30a35,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e3348e7a1a07b4, 0x00754d8909a6eec6, 0x005874686c15ab64, 0x0022232d7e4200dd,
                    0x00edbcbc7c1a6c66, 0x00690f647af1e464, 0x0029989bc3971b41, 0x00b77369ca3cdcce,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c1394660ea31be, 0x00d3cfd254114c91, 0x00e831c785826548, 0x002971d07bbcb0a1,
                    0x00570b731db9e1f6, 0x006e07fee68e513d, 0x002deed200bb8902, 0x00d75df7f4db9ad2,
                ]),
            },
            // 3·256^40·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00de1b1e899b3092, 0x00341f09eb5ed774, 0x00fd9ff7f77a66aa, 0x00fbdb641f028c7c,
                    0x00714dfcdb1483d1, 0x00d028a096d0cdd2, 0x00ec17bcce271ca4, 0x004aeabc2c7d60b4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000956eed649e4ae, 0x005fd91455b093c0, 0x00051abe83a61d2a, 0x00661b8953fe9524,
                    0x00582701d33ad39f, 0x002e5153e8277307, 0x003748ab9505e06b, 0x00fa4a6b937a1f2f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0057c6b32e35620b, 0x00583e6bb8fffcbd, 0x002fb9b2836dc6c5, 0x0002036d6d3f72d5,
                    0x006cda17e3465ced, 0x001cb592854f7240, 0x005f765e50073018, 0x00e39ec0098555d4,
                ]),
            },
            // 4·256^40·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0000ecbc9c290d30, 0x00582fb97925f2fd, 0x00ffdb89bb0debc1, 0x00f47368acd68381,
                    0x000bf85b06d29b9d, 0x00c9b051d4eb02c9, 0x009dbcb31d370e22, 0x00d284e10ced1c3d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00afa27737155ccf, 0x003654d08b39b416, 0x001390e147aa2826, 0x003814cb8d3c2b99,
                    0x00e29af1fb7a0e03, 0x0073e4182497f1fd, 0x0089b71d919c4ccc, 0x00e596d4051b635d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003a29ebf2c6b8d8, 0x003252bf1799d650, 0x00b35bae9fd01f12, 0x00ec083eaefd5de5,
                    0x002be6c1dbf37309, 0x002ddf56d190e24f, 0x00c3e9e79fa5eaf3, 0x00328b2a059f8c9f,
                ]),
            },
            // 5·256^40·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009c8e45c143e611, 0x0022f2c7ab9b2dac, 0x008236078b88a40c, 0x0048dfc74328bd22,
                    0x0062326bb27b320d, 0x00434260c4ffde8e, 0x002aab5a5c0a02f4, 0x0047217177bed2e5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003da5a76cdf4a4d, 0x00302c28f2800151, 0x0082951d9eb12aaf, 0x0077d12d8166d365,
                    0x00eacd62d71dc661, 0x00d0d0a79e433bf3, 0x00f116147b0c792a, 0x0062c383eea2334c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c537c35d5fa56b, 0x00990145373b5947, 0x0051ce4142b2c039, 0x00fe7a1f520ca8da,
                    0x005e8958590ebed7, 0x00b6b934e8dbc97c, 0x00601ffd4355abc7, 0x00ddc9939be24c82,
                ]),
            },
            // 6·256^40·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00471c1632583c47, 0x0056ab983d7d57b2, 0x0094c4194518a06e, 0x000b4546648c0968,
                    0x00c3152e45b6c712, 0x008b0d5e23308a0f, 0x0072a04c028d037d, 0x0054efee4db9a3c1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008e182d93bec343, 0x0067e4428359de2c, 0x00c22b0dc158429d, 0x004a70c8f846ad3d,
                    0x0022b3653414acca, 0x00355ffdeefee0b2, 0x0067b126e5e8a2eb, 0x0025d8d4b1e01cbd,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002b49b1d3330112, 0x0015e389bec0cbc4, 0x00c64a71bbd2002b, 0x00888fa7c069d52d,
                    0x006f15cc5b1f8a22, 0x00f5a5d5c90f64f7, 0x00b1af7b305a1496, 0x00bef429f8edce52,
                ]),
            },
            // 7·256^40·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002a2cd2dd6f8748, 0x00018bd69cb61c47, 0x00911a84a025bb51, 0x003351bb0d51a9d6,
                    0x004859528dc1b8da, 0x00633b8b3445330f, 0x00f95131000d77d1, 0x00a0ab10b6195255,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d62f8a3594d410, 0x000cd157d27a3f99, 0x00d9c2b785731ae2, 0x007f2f16ae48b488,
                    0x00ca8a7e76d32d43, 0x006e1b2b64271155, 0x004d256508eed645, 0x00cc8d2e85d01eb3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e1ed801f4db787, 0x00afb870c016be89, 0x00c1ab9b16360d38, 0x0083d32cec1617ef,
                    0x00ff3616554aba5f, 0x00f666ffa361100c, 0x0064c58277a690a3, 0x002e231389c2b5cc,
                ]),
            },
            // 8·256^40·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002030d935987992, 0x001027e4da224dbf, 0x001e805c510fcad1, 0x00d7c28af1637570,
                    0x00f9b3f4d4f1b1eb, 0x009d6a8505afa7de, 0x00f604c7af41b77c, 0x00a0eccc09dc7087,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ac2c111991cc9d, 0x006cd45ce39a3618, 0x0089922b0f13f269, 0x00f3b530b4ccaa79,
                    0x00e2a4dffd7e9e5e, 0x00825cfb83be8973, 0x009b410e08511dcd, 0x00fb33264a884c13,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000ae5f68ee62f4f, 0x0024e95e2c835013, 0x00fc490ef4ce9c20, 0x004fc4996142c228,
                    0x001f11b3759f1b21, 0x009586971a514406, 0x009eaeb1d03149e7, 0x00934b8f8e2f07c2,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^41·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b6d1b81dde3690, 0x00975b3c4d1cad71, 0x00bb7295be7ed742, 0x00b33b1d59aa8f9e,
                    0x0026dfb84b8e07a6, 0x00f69f46d5f84763, 0x00c20fcdf0c08b2a, 0x00daa8cdf1ebe6b5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009b16f1519e56cb, 0x004a93066ddfee07, 0x00205f52306c4d16, 0x00c355a1506cf6f6,
                    0x0034ccdb6369b69b, 0x0009ef8ea7acbdda, 0x0030b522f190c41e, 0x006cd9f478332e59,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00113f2fc0bb2592, 0x002a7cdc21b99ecf, 0x00ae968ae539043c, 0x002049edf50a0cd6,
                    0x0075b816267c3d6d, 0x009f83e2146e476f, 0x00c90e9a2a573278, 0x00b570be24f5fa52,
                ]),
            },
            // 2·256^41·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006ba5149058c381, 0x0031f66cb745826c, 0x0013c3998a73da7d, 0x00cb3e4c809003b7,
                    0x00fa9e6cbd314220, 0x008b31a3388f93b4, 0x007f92c8367903bb, 0x001aa57e67a01093,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00338c1f0474bfc9, 0x005050a461226874, 0x006907642d0d34f1, 0x00a972a7f1b242eb,
                    0x00e1a2f32342c25f, 0x00f109da01dda4e9, 0x000e07312cf92b16, 0x00c546905c95a64e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00dfb2187497bd0a, 0x00abdd63ca51fd6e, 0x00fb109a90dea444, 0x0022bcf98283f9d6,
                    0x00d1a8a874cd7bb6, 0x00b5d97102ce02eb, 0x005e735f03cf17ba, 0x005a73759d203515,
                ]),
            },
            // 3·256^41·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b9a56cb7ac8afe, 0x00004469d1bf239c, 0x00ef2ca6d1128700, 0x00346c04469aa456,
                    0x00e2b00e6c55724c, 0x0090743c53fd03c0, 0x000d37b57ea24f55, 0x00f60adfb8d4fdbc,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004ad526e8a95f38, 0x001a03002aa53e54, 0x00f48e78bcec55fb, 0x00cb4ac9aeec0c19,
                    0x00c5fc96574141a4, 0x008b0a2b591e7381, 0x00529d6c1b09ce3d, 0x00b569fb3851fcd3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00239cf217ee441d, 0x004a672de3a25534, 0x00c6415b9c43da7a, 0x004441c0f926f3e6,
                    0x00f5a8bfb27d86cd, 0x00609c2191a225fc, 0x00f22aa305a9cd2a, 0x00852b259cc3cc93,
                ]),
            },
            // 4·256^41·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009fc6185e859141, 0x00855e504ac52e6c, 0x00fe09128efc9c21, 0x001d5e3970a4e93a,
                    0x00c4df2044971a8a, 0x004ef8433ef1b179, 0x001877e353abc6c2, 0x00efb54868205557,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006db2cdb1a07dce, 0x00f061ece3ea57b6, 0x002fec31f31ca3c1, 0x00641603d311fec0,
                    0x005a3c5246f0b9b9, 0x007a9418c156d75e, 0x009dd6bfc403f24d, 0x0091e7a7123f39f8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002175aa2b878795, 0x00f1b14e076f206a, 0x0055cf65c3af0913, 0x00c2842edd845e72,
                    0x001a50bc024f3ddd, 0x0005a66f43c86b64, 0x00d2a3855e382d28, 0x00cd9e4d659bbf45,
                ]),
            },
            // 5·256^41·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0074aff83a92ca81, 0x001eabefb777e272, 0x001733cf042ea832, 0x003aceaf52d5402e,
                    0x004ea024a0324fde, 0x00fd1ab04e40d1f8, 0x00e823387856f49f, 0x000f8e18463feaa7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009a6e66b1275623, 0x00051a0487529b14, 0x00d1cb37a5b41856, 0x000e69ac9498c2f4,
                    0x00997f4f0a97907b, 0x00c6c87266d4bb12, 0x0071063871cff0c7, 0x009253c633e47dca,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a84b89d8261fa4, 0x00e28e75d4bd37db, 0x0099c1d17658d39b, 0x0061cb18c2b44169,
                    0x0017e6838b13e7d8, 0x001b6a3f84a1036a, 0x007a9026bf26194e, 0x001971cbf0cee21a,
                ]),
            },
            // 6·256^41·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00dd1ee8860b65f7, 0x00c3ecde6aab77ba, 0x002e445be090c4ef, 0x0052ee34898e84aa,
                    0x000e00f4f60a091c, 0x00bad09d8e0b8b2b, 0x00592b15d6eb3252, 0x00904c1f0c2d189d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009adf577c35d67d, 0x003e92e96b983a7b, 0x004a078b4c1a0579, 0x00ecd4d4f6358a61,
                    0x00fc0c88b66aff75, 0x0009b3855f6036b2, 0x0079b97a0b0963f0, 0x003cc4b1b3ec4552,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00898a989158c29e, 0x00dc7a8181bc96ae, 0x00d1052fcee6ef70, 0x003555b7bab205ad,
                    0x004438bd26de769e, 0x00e7f54b7d7f5b19, 0x0069dd19be7c9fcc, 0x006f92753cbe8abe,
                ]),
            },
            // 7·256^41·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009d442b19a25ba7, 0x00d8a98b93cf7233, 0x004c03467df8414c, 0x00448c3b1ecb89d9,
                    0x00d158642b6c1b68, 0x00d9aaa53f9ea545, 0x0026e45bb9fe59fe, 0x006db161ad325224,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005114c296320fcb, 0x00f9c7738443bab9, 0x001ce2d115506dbf, 0x00dc2c8ffd303568,
                    0x0091c722fed8b80c, 0x00ff3c406fa1c514, 0x000dfab64d640de1, 0x003081c532e1dfa1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0000538fa9d65fe1, 0x007c34cabcf9d73a, 0x0063165195d921e5, 0x001417a6ead245b4,
                    0x0014efb1e57a3183, 0x0010e73dde0a4a0f, 0x00cc92c585609bb2, 0x003ec347b585f267,
                ]),
            },
            // 8·256^41·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0096266f08c498f6, 0x001d1e52e30bdd69, 0x00d85b29ab0de42c, 0x00c1e238b8214460,
                    0x00f5fc5efb342963, 0x00b585ad7a06d366, 0x00764c75d8c34448, 0x00d1cc7f033008c6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ef87af1b33e841, 0x00e6db2ea352bfd7, 0x007757384a2dd4d1, 0x0076f267a26e5de8,
                    0x0093fe93878c126f, 0x00f74ebfac2d59f6, 0x00de263474bb3536, 0x006c8939d89c63bd,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0044a1839b997154, 0x002d667a75c258e1, 0x00ea52b5ef1165a7, 0x00298a48c7053452,
                    0x0087a167ac4da499, 0x00e5cc0cd4a3a24c, 0x00e254185a64f00a, 0x0034e95aca2e195c,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^42·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003ec65591d9a79f, 0x002776455d667da0, 0x00846e2e093e459b, 0x0036c156fdc899d5,
                    0x00f425e3f93fd0c6, 0x00e7d903452443e6, 0x00235fad76692517, 0x00dae0519b428400,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b1689ca3611493, 0x00d1a3711766e247, 0x0009b441f78d29c0, 0x00eaaa2b81e2ceaa,
                    0x00df49a7ebb1dcae, 0x0096523dd35e7c39, 0x00e7f029bc40ecb0, 0x00d0a185ffbffb91,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0035a6ad5f83271d, 0x0090dbf18fb5035e, 0x00f5050c042993a2, 0x003688d2c2bbffc5,
                    0x00cd76ace3b4346d, 0x007845e65dfcab1e, 0x008c4222f94e8711, 0x00f9c6797b7424e4,
                ]),
            },
            // 2·256^42·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001af34c23057a26, 0x0025c0bf41fcf807, 0x0005bc9c72db1676, 0x001afd77e2f5fb26,
                    0x0021fba08ce6fc1d, 0x00396c5d00d714e5, 0x00076c4ab668b0f7, 0x00fe057c6c6bea2b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ae6230a0a06ea7, 0x00e6901208dc5de0, 0x00e050bdc747cc15, 0x00ab99a524307e4f,
                    0x0055ba89f8ff7496, 0x00b04444fae13977, 0x009d1f2c4d46341d, 0x004c31948566cf3f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0030369f1311617e, 0x00d70b8a9eed5aef, 0x0047220509126c50, 0x0099c380d09edce9,
                    0x00f3c0ff5f577a9e, 0x00a5794960985c8d, 0x00e45afa5379f196, 0x003809c3b4e48633,
                ]),
            },
            // 3·256^42·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007731c21eee1121, 0x00e8536f60486dff, 0x000d12fcb1d41be3, 0x0005e7817660dbe6,
                    0x008b1bfb0aa5821c, 0x00b1c01ed82e7595, 0x001f11314c0a2279, 0x0055f8267dc2d62a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0020fd1972418fc1, 0x004ab67aeac7e841, 0x0025294c0a965c52, 0x00cabe7d5ae5c0cc,
                    0x0062d267287c0f5a, 0x00e915542ec6014c, 0x0073995bdfae2ea7, 0x0086eceed6cddf50,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0036cb6b11316ce3, 0x000d390a793f87c5, 0x00023ae3e7baecdb, 0x006a809aab130e3b,
                    0x003f432fdcea09a8, 0x004b8a742c6e242e, 0x002b46ac16ccf6ad, 0x00b10882be9e50a5,
                ]),
            },
            // 4·256^42·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f5c0e46d77fcc9, 0x00e985a3d72dbd7b, 0x0007dd876f3fee96, 0x008e3d7e14ac092c,
                    0x00d43a32b32d1bf1, 0x0004bd425877336b, 0x0091a06781f53f26, 0x006ad2b1aa8edaa0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004e6359931cb18d, 0x000883aa47a00fe5, 0x00b02a79d42e72af, 0x00e61647fdb6680c,
                    0x00261c47481382c3, 0x002ce547ab0ddd38, 0x001d08b4ab0fec8e, 0x00a08eabbca0dfec,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005032509681d992, 0x008349a36604d8e6, 0x009c9c013b1876e5, 0x00495f10bf8f6e49,
                    0x00ac899db1f2f45a, 0x001721bf98d2c42d, 0x007d15bf7c592122, 0x0048664abc109d0d,
                ]),
            },
            // 5·256^42·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d275f203d024c6, 0x005b627df7605e12, 0x00db162f621036ab, 0x005430b797233bb3,
                    0x0089aafe21565304, 0x006d4ca03b5c5756, 0x00f79fd38a1ae08c, 0x006627fd6e157f47,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007fd30a32f1bf72, 0x00c40dc9bea368e6, 0x002cfbdb7526f8fc, 0x00a3e1ee6e26318d,
                    0x0002a4639913ae39, 0x00ba42c2e77aea95, 0x001f69ea4e17d59a, 0x0008423dc3ca17b9,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003f79e117cefa98, 0x00f3daf20d648757, 0x007cb4a36dbe96da, 0x0025c7b1da1aea75,
                    0x00664edd9b038ec7, 0x00b697ed562e5cdb, 0x0086d2d3e0375834, 0x005337a8b2fee219,
                ]),
            },
            // 6·256^42·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00645ba5019f0c82, 0x00bf1235115a935b, 0x00aa73c71dd46900, 0x001273fe58c88cf7,
                    0x00f39b56889be865, 0x00c60aa37f855813, 0x00d371f0f18d6229, 0x00a0ea8e1e26aeb6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d16c57f602c287, 0x0070223232d49f7e, 0x005c2c3b2edfb549, 0x00e9996a49098993,
                    0x00086d43517f3463, 0x001c44877513876b, 0x00ace32b7b648854, 0x000ca05c40707e45,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0045997b08eb5b95, 0x001b0107a300f02f, 0x00f8bff94cc20d75, 0x002e8a80edb82d49,
                    0x00f6b9d4ea73cd63, 0x0084b4b34655bf32, 0x004295063729277a, 0x00db8f8a7a37bb3c,
                ]),
            },
            // 7·256^42·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0014726883f5e1d8, 0x00110224784ac5a6, 0x00fd37e0585fb7ad, 0x00868b57d56aef8e,
                    0x00a7080143e1d103, 0x00c000b66c03de58, 0x00fcc529a0ac1434, 0x008e9cbc0023b649,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00a80df5096de588, 0x008566cbbd5bfd42, 0x00b80c27159a22b3, 0x0042f8c9f6c00eaf,
                    0x00004843062e2faf, 0x008fcb996d7e4255, 0x00e9b3d8e220e257, 0x005fd142efd377a3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0076590f5102d335, 0x00aadb53a1007290, 0x00a8c952be59fe69, 0x00f243effcaaa1f4,
                    0x0093189e2af0cb57, 0x00bdbc075a1355c7, 0x00e55103dcc35612, 0x00c43ea98ca810fa,
                ]),
            },
            // 8·256^42·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002c435f052b0185, 0x00b2d64208051e8d, 0x00f48ee4020ff6ac, 0x00991a55f3085965,
                    0x000f79bffe50fca4, 0x00656090438ffc9d, 0x00aacd35f5fd6bd7, 0x00119fa4a551ba41,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00337f776b479259, 0x00325f7c16d561a2, 0x00d766a8284da15e, 0x0083c87e15e4d24b,
                    0x004be18fb6c58d4c, 0x00a693facdd44f09, 0x00ab7aba76807f41, 0x00687d34f600a2d0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bc4c23f49d9385, 0x0082c5f01ca269d5, 0x00aede92a6a08f92, 0x00929f7e0a2a8bb1,
                    0x00eca01292e784c9, 0x006c126fca130632, 0x004a8e65003c43cd, 0x009d3facab8e6d01,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^43·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00acb3c1f4b9188f, 0x000968fe0eaf86b7, 0x002873919e406dab, 0x001742a38fa97794,
                    0x007d680ae7eba535, 0x004c0172c8ec888a, 0x00f4cd72aad5dda2, 0x0019c008a2fc673a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dc4484de527f7b, 0x00f0006e69cf1ee6, 0x00ad0e5f3018d58b, 0x00e2d5a69207cd62,
                    0x0044f4cf9041aae2, 0x001813f0f684397e, 0x00a2f1d3618f2581, 0x0070b3caff90b9f7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009899a2a0c80df8, 0x0061b24f989ded1c, 0x00e08ba0bea8f07a, 0x0058a3ab1d9287ec,
                    0x007fef27fc368383, 0x00737d6423b6cf5e, 0x00477ff9befcb908, 0x0056207a0f60062e,
                ]),
            },
            // 2·256^43·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a1e2ffc96c2a7d, 0x00bfcd399649e087, 0x0039514bd454a6c6, 0x007bf8b496b65f3c,
                    0x00f64e1c21b9fa49, 0x00d20a510fe19bd8, 0x00e165cea06f5bf1, 0x00a283a024b966d8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00805503fd11a8d9, 0x00586d004cad5dd1, 0x00ce36cdff4e600c, 0x005fe9e802486093,
                    0x00ec8a7df06f373f, 0x00330bc442ab744a, 0x000b498231eb33df, 0x00218fd02ca78593,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e4d3737f30f1b3, 0x00fd4ccc0f926169, 0x00e9c304ffa97ec6, 0x00afbc8b4eb283bd,
                    0x00945b735bc37c89, 0x00207d5a9cac4f4e, 0x00b97493777842cf, 0x0062527a29200131,
                ]),
            },
            // 3·256^43·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0020f9456fbd8187, 0x0069dcdb77d59c9b, 0x008fe10397c18bc1, 0x00c458dee113c351,
                    0x0005831259dbb397, 0x002446e39ca3f0a0, 0x0053725e5bfc798e, 0x00e1a4cb2dabf1d7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004e563b6e7001b7, 0x0097f5bb9b2361fe, 0x00db84ee7d757239, 0x00d928689faade3f,
                    0x00b5367ff5ad5d66, 0x00c04e7fe1b92f74, 0x008fa3444a569c1d, 0x0058b238b7d93284,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ba96afeda3b8a2, 0x00e1515eb85f2b48, 0x001d29a13b00ed5f, 0x002578da45756bb2,
                    0x0002e2083831bd31, 0x009ad8e73588cf8f, 0x003a6c2763f9bd39, 0x00c4385f31403d4d,
                ]),
            },
            // 4·256^43·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d2b196c426a73b, 0x00624c9110af0431, 0x0080a0f662539579, 0x00c0083baf6ea9bb,
                    0x007e45a91892cab6, 0x00fa24c7e1bb8098, 0x000628547d118591, 0x0059b03c8e25cedb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c18eb86353d156, 0x0029b94661cf6c0e, 0x00ee3db9d63fa37d, 0x00e223521d1be0e4,
                    0x00b8fdbab7aa328e, 0x0095de144edc1d2a, 0x00972435ebb3432a, 0x00cbf376c1eae2b7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c396471d8ec43f, 0x00532f807aa57178, 0x00e76fb4a17b7d12, 0x00224e60373aa5ac,
                    0x00e9cd7ee42c714b, 0x00a3ffe4e9f1c554, 0x00faa75d74bb67ed, 0x006c92920c1ac4d4,
                ]),
            },
            // 5·256^43·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008ff3e3ef564098, 0x0006a043e5626a00, 0x0011daf2986f0672, 0x00898a6b8f322966,
                    0x00169f240db78961, 0x0056ed41f46ccc7a, 0x00d8e7c07764151e, 0x008a904c492a0697,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00cd69339b6ebfb9, 0x00be394ea63e59ac, 0x0071ef0e6a9eb495, 0x00f74e014d03ffad,
                    0x00ff85fe8e64a8d8, 0x009efddbebab40d0, 0x00c81a1512bb7519, 0x004eb141cf48fe8c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001a48da5873c8e3, 0x0079f801fc02fa63, 0x00019be0390a65d8, 0x004bb07ba0020cdb,
                    0x00aff3a4da0ff07b, 0x00023de3243c781f, 0x00fb4698f9f47eb5, 0x008b04baacab8a7b,
                ]),
            },
            // 6·256^43·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0026f89a27e3e628, 0x00745e24030570a7, 0x00a543c476ae990f, 0x008f4c6b26dc67c6,
                    0x00c731cc1cfd5c7e, 0x0059d45e56be88ca, 0x0019108cf8ab3490, 0x007786a43ee6c661,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00544b814a203b78, 0x00dafe92d9d10795, 0x000ea70b8a50ae58, 0x00fed260c6d862fe,
                    0x00298235c4d7b860, 0x0078d1ef4f39fc65, 0x00f2e58121be0790, 0x001a01aaee5d7d49,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e45ce04470fda9, 0x00a477ed57600b79, 0x00a4aea37a366611, 0x003acbcaf45718ed,
                    0x00ba1493765d7e92, 0x00e7707195e43b19, 0x00ac2faa07e9bf6e, 0x0079e6f91e82c9f3,
                ]),
            },
            // 7·256^43·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bdb115ca46c1e0, 0x0034c0c85610ac81, 0x002c1c4b7bb269b3, 0x00f0c7dc702a0520,
                    0x00f51313de59f29b, 0x008cea35ba2634fe, 0x006e7510ad9fb298, 0x005c3160610dc07a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005580b3bf06f7a0, 0x00a8ffd61297363f, 0x0092f3229da782c5, 0x008802f217741473,
                    0x00923655d0b275ba, 0x00cd48b67c927a14, 0x00b2b3df980c5192, 0x002eb055324eff08,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006f097abe93153f, 0x00fbeb4ddae55bb8, 0x0045ca4cad02856a, 0x00d0121aacf8d077,
                    0x00aa529aac823a6c, 0x00061ca85210e79f, 0x000d951027aec18f, 0x005b425a309b8413,
                ]),
            },
            // 8·256^43·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bcd140b9d836da, 0x00530104be17e28e, 0x00e02f7a257088f1, 0x00faec9c22a3e52a,
                    0x009c5e66afcfe622, 0x005d6a9b28ece0e7, 0x006d6b61373eb653, 0x00da922567ef56cc,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x008865be73680b02, 0x00fe29fa6d85274c, 0x00c7e7b3ecba9dd9, 0x00bba0d56d09e2a7,
                    0x0026e4888aa1d9b8, 0x000901a441ec1687, 0x00736528e2bd54dc, 0x004ff58a4b70541f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00730bc178aa4e06, 0x007eac476bc08529, 0x00fe0caaf8456187, 0x000c699e59264653,
                    0x00721fc2c64a8594, 0x00acf5b1ae4fe3f9, 0x0043d3e37a73d525, 0x00fdefc299041151,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^44·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00107164c16b9b64, 0x003526e24743911e, 0x003b5d6dcd66f03b, 0x00ac5c73c20a58e3,
                    0x0079647a91d89d7d, 0x0023462d17d3ee79, 0x0003170409be2d84, 0x008e53a91ad5c92d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ac20db23a1535d, 0x0070d0617abe2a9d, 0x00b680185784b85e, 0x00ce2fee87c4f732,
                    0x0011c176a5303372, 0x00ef57fe2ed7bd7b, 0x000650befbe97cc6, 0x00808636006a19f2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0001a755788f0360, 0x007a3ddd1f5b70d3, 0x0012deeaac2558dc, 0x002dbaa0f40c39ad,
                    0x0021a4a35b94c255, 0x00b197061dc056ca, 0x00881d588281e9f8, 0x001330c66657130e,
                ]),
            },
            // 2·256^44·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0012ab5678ba010f, 0x00a741ea3e54224f, 0x0034cb30a0393b0b, 0x007c925e3b806b9e,
                    0x00d6c0a913fc9d4d, 0x00a2dd1c3ae051f7, 0x0074f8c9486e41d8, 0x0050b3a580823909,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0029a1ebe8190f73, 0x001e76c7b3399cc5, 0x001afbf7df1f378e, 0x007646341ed2ad2f,
                    0x00dd00279490222f, 0x0015ad2a9da9ea53, 0x00c984d0ce732a7b, 0x0089e8906d5e459c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009f8ba8b95d2eb0, 0x004e099e0d2b03ab, 0x00540033388c8d3e, 0x005adb73a2d83d95,
                    0x00a088bfd6355b59, 0x006ab589c1d46b4b, 0x00cc2fa0d493ac78, 0x00431141a2f8f776,
                ]),
            },
            // 3·256^44·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00763d92d12aa3de, 0x00292063cecc29e4, 0x00d8714284eb0f1b, 0x001f1dae3fabdda2,
                    0x00cc67e194ead811, 0x00d0f8349ebac95c, 0x008e90c2faf2e6a2, 0x0007e1fef43b4671,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d0eda63bd3f99f, 0x0080eb650a093fe5, 0x00359bd323889e20, 0x0085e877448b8ddb,
                    0x00a3d227bacade10, 0x00c939236cabb1ba, 0x00687f2da5418c49, 0x004b2b1403c31185,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bbc8ae26f5d5f8, 0x00459ffee8d0e9ff, 0x0036392939d42236, 0x0058cc13e5670ed8,
                    0x001ff6a7b3d30fe1, 0x00464ed8acd2e506, 0x00a80e1eeb76e063, 0x001edee7d6526ed8,
                ]),
            },
            // 4·256^44·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d5182b944844a6, 0x006e77291c8c7318, 0x00b9cb6a66d5aff4, 0x007f6cf712639718,
                    0x0055ac5e6a6e7da6, 0x00cf88771f6e35f8, 0x0023660583efd96e, 0x00a1a68f16691be2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0000d4c00714637a, 0x004faf76d8a29dfc, 0x002ecb3a6b18bacd, 0x0044d834e0b1abd7,
                    0x00eee849990adbe2, 0x004efcdb4f5a7512, 0x004f2110c1b0627f, 0x0035f1d5682f293a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00aeb4216c4211ee, 0x003e64fb7d82a861, 0x006c601e1ff418f0, 0x00d4977fe241f4b1,
                    0x00d950f744031f2d, 0x005b6c84041f0af7, 0x007007080cd44588, 0x0000d186d16299ef,
                ]),
            },
            // 5·256^44·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a573ba34837253, 0x00864f79920795bf, 0x001d39346f4a8c24, 0x0000a868c0bd1fd0,
                    0x0036e6a8b3613f37, 0x00b4580a5387ea95, 0x009dc9ae11440e2f, 0x00758452260bebae,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0028054aff58a673, 0x002b9afbf33ad996, 0x00291fe53f0588fb, 0x00697d897c63209d,
                    0x003f495ca34923ae, 0x00d5e4e758e5b695, 0x00cdb145ece24608, 0x005db0516ed0815b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e933f84308121c, 0x004866bb3fa478e0, 0x002c2176a68f127d, 0x00616d290421fd3c,
                    0x00c174fd7e0062da, 0x000e3978f510bce7, 0x0082ef3527ae19b6, 0x00902c603bacdf27,
                ]),
            },
            // 6·256^44·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e302b5e7881dd3, 0x00c77973f9eee7a8, 0x00653ccc73b885c1, 0x006281dea2053c79,
                    0x009c3e560d2c6cde, 0x000793d8ed103fd9, 0x0020e7c3438b55fe, 0x0038e495f050627a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c686ba3e5ced83, 0x0054045771cad091, 0x00c645301699e05b, 0x004fab37f9cc85da,
                    0x004a7e458915238a, 0x006a768442688a56, 0x0049ab019a383c6d, 0x005fa6da49d6d5dc,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00157457cdd1c34a, 0x0092db0b41ee8af7, 0x00ec02bd8bce550d, 0x00f92b2689a81acc,
                    0x005a6c558d5a038e, 0x004c718940619603, 0x00ae00406256587a, 0x00586822b983a2e8,
                ]),
            },
            // 7·256^44·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0026d206da3dd86a, 0x0083a3006c8ebe13, 0x00ea09f4ff2ce414, 0x006fa601c0ef8672,
                    0x0034bc6876abec7a, 0x00d7f282b3eb602d, 0x00df6bd577044349, 0x00ab0308dd1bf232,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0085800c93866895, 0x0031ff4ae0af0d24, 0x00f9f9b1bab64ef9, 0x0038c8d566ebe756,
                    0x0045279853a774d4, 0x007a50e3ca96b9d4, 0x004a402ea07ab07e, 0x00ec4073cbc58647,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b26e1d50852945, 0x00dfa4c10c561280, 0x0056797b3f1d1ab8, 0x00fd6f621775e1e8,
                    0x003664417ced12ea, 0x00ffc8c85a44da22, 0x00b5447fc9671502, 0x00ce3b1744336f1d,
                ]),
            },
            // 8·256^44·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0087fcae1d6a2908, 0x002636f99f2f9f31, 0x007680153708e498, 0x00b701d6c91719e7,
                    0x00967b92ebf64536, 0x000518fa747f5ce1, 0x007ff6a6f3856229, 0x009cdf6e27984f1a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00698eaa5316ea02, 0x004834d5cb1446af, 0x004b6ef93aa3a1ca, 0x00348b96991a6210,
                    0x0027b43460200dfb, 0x001fa0dfe6a3708a, 0x0053e08aae1c9fb4, 0x00992b1277fea7e9,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0002412bd6a19f54, 0x00a7f7e15d4fea0c, 0x00c7e4cad5a0a073, 0x000a597d4ea96b27,
                    0x00eba5843f412cd0, 0x00efb7e8b59cf778, 0x00cd198eccd654ae, 0x00d634c882780a40,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^45·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008c55fd66fdfba7, 0x0038c7ec93846d5e, 0x005141fb25debdc0, 0x001b790b6103154f,
                    0x00540f1a055f0132, 0x0065b1b39841475b, 0x007fcdbf4b74e1bc, 0x00707509ab5b23e1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00eecce2c3c9050c, 0x00fb86c0381fef5e, 0x00a965a769401eb2, 0x0025d554e217c964,
                    0x00417374ae850e0b, 0x005ff03558e79a21, 0x008b253c6d8b5f7b, 0x006f0b850daa9d6f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006d57c3a5be8c76, 0x00711d6f4c992be8, 0x0025f3d6b61183d4, 0x00ab7500d84874a0,
                    0x0091e5676298a3a5, 0x00314bb02156da56, 0x007f09aa2f15477e, 0x0038fe06492d4640,
                ]),
            },
            // 2·256^45·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004b9eb742f5b72f, 0x005a353874358fd0, 0x0065a690c0208abf, 0x00c7c1fdd17c2765,
                    0x008c4d788bff9d9b, 0x0062653759b62605, 0x0066d5c6669e4b10, 0x000dffef0bc4151c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00cefaba464c0f8a, 0x00d5c8782283fcb0, 0x00a891788a0d070f, 0x002ae73c4ee603f6,
                    0x00119191f8950411, 0x0094c2fd8549f59a, 0x00ec90a40421beb6, 0x0003bc7f5e809a90,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00851b3a2b0e967f, 0x00fd0c978b13bdfd, 0x00a9d8f459eaf0da, 0x005c3dd9a796d08f,
                    0x009a55fa78b3af13, 0x00b15d91dbf943c6, 0x00fb09a431b4764f, 0x009ad8b6030021ca,
                ]),
            },
            // 3·256^45·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00505b3542765076, 0x000f5cf705348c18, 0x0022d6617b63fa45, 0x00e65265108f8e33,
                    0x008fbdfd06034e7c, 0x00016c8d85658031, 0x00b1b9edd3072687, 0x00ae612f1c0f5df9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00578df69b18460a, 0x003309bbb4b3281b, 0x00c54bf7b380175e, 0x00404c1aba4c5f55,
                    0x001d82fd38bb072c, 0x00d92e423f1b4d76, 0x00626982d6b55f28, 0x00854bcd9a2ad2b3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0018327481097862, 0x003dee48abec79db, 0x00a593e53b375ca8, 0x00bbed985d6618f6,
                    0x004152c9f507212b, 0x00f9272d4de8457b, 0x00e16cc1c5474316, 0x00b95783ce37acbf,
                ]),
            },
            // 4·256^45·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00183132d5111181, 0x007778964f05c79d, 0x004ce05737fc8fb3, 0x00fab177f993ea3a,
                    0x0035a049c8458bcd, 0x002e812d29695ce3, 0x004ad55729e35267, 0x00a5af0993f1764d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00cbddc296776b0c, 0x0060c0341b863fa9, 0x00a007b717f39cb5, 0x00bff3286bf123e6,
                    0x0043ea7d88200dec, 0x00254a9c5cb84e4b, 0x0068bb3ef384ba19, 0x00ad801e5499c80d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x006f9128ac77dce0, 0x006e7ffe6e95a129, 0x009db9f773e6ef3d, 0x00db08b77078e5ef,
                    0x004d9fe02a4511d4, 0x005d7e04e6d2056d, 0x008e3da0c60fea01, 0x00fff488af6fa2c2,
                ]),
            },
            // 5·256^45·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0079a2f0b2a11cfa, 0x00d382530114df05, 0x005391ffd315a6eb, 0x00ebf4da284174c8,
                    0x00d89f909151de9b, 0x00829d1f7c19bc1a, 0x0074a302f23a6772, 0x002d39c0945fc4e3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0014c841b02ce85e, 0x00cd585b08530def, 0x0074d9cb6ef6a08e, 0x007ac20243556d30,
                    0x00d7e4055dfcd33d, 0x0089fa145302d3bb, 0x00cced2a234b1379, 0x00c04c9e509e89e8,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00af357a7bf8b754, 0x007a12d5985e2c2d, 0x000ed06939a73eef, 0x001d58a505de281e,
                    0x00a1580bf33b6675, 0x00c98a033613b243, 0x0057ee89065ec4c0, 0x0070bf77fbafd747,
                ]),
            },
            // 6·256^45·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00667e5da3b8ea83, 0x00eb078754cfc550, 0x00eff8ee00baa90a, 0x007d513f018b73b8,
                    0x007688a9988a268b, 0x0034234c543da92a, 0x00d3ab4afc419e4b, 0x00c5a1cad0534ebf,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0054eda660b5e868, 0x001a635afaa03336, 0x002806844629ea3c, 0x003045309c5ff258,
                    0x0060e866c7339156, 0x004c5906b8a120ea, 0x001fbfba0ee06a29, 0x004a10c63657674c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a021ebd67151c0, 0x00c838696481bf06, 0x008129baa6178c61, 0x009fab2128dd632d,
                    0x0043c5d80ce91937, 0x007165ff36b006ca, 0x00578d9a322bbe45, 0x00db8168958a78b7,
                ]),
            },
            // 7·256^45·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00db2d6d34e3ec32, 0x00b9df56f5767a6d, 0x006a85a070983e96, 0x00a6c3f665764005,
                    0x00b80b82a04ae6c9, 0x006d79850e9dd4db, 0x00d9f40fa5b57e0d, 0x00b5aa73de9e1358,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00da0043e75505c0, 0x007d2def52c0eb31, 0x00b1fb399be2ef01, 0x00ffa9cbc9c54f8c,
                    0x00e0646f999743f9, 0x005885edc516160a, 0x000e78b545a98bad, 0x008c921a9e187b5f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ed8b21d7b27216, 0x007175a5a514b0bb, 0x0081db008e032162, 0x005ece4de399fc01,
                    0x008df1d3a7b8836a, 0x000c1f78cab65482, 0x0098901ca2aa482a, 0x006d87d05c3cee2c,
                ]),
            },
            // 8·256^45·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004fcc2683c58e9f, 0x00b595b0b8678bfa, 0x004f315f88973ca6, 0x00c8ea1d59d5e53e,
                    0x008563ba70d5d4c2, 0x0046a7e2b02393a6, 0x00e308203685d215, 0x00baade7e9447c6a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e30015c549c729, 0x00cb8fd88975cee3, 0x0001063aa8a2e5db, 0x00cf8915b5846277,
                    0x0015a8aaa6413f84, 0x0029ded773afd490, 0x0012cb41ec82ba3b, 0x004496c05ce3896c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e15268f173fec0, 0x0099c3bfd761d70f, 0x00648c16ab6a699f, 0x00d50aa63f4e568d,
                    0x0024b48335585202, 0x0046f39ca5755a0d, 0x007b796f23f7d385, 0x00ceff6125e7307f,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^46·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0043f2a021cf4303, 0x00cb4b44c00d93c1, 0x003bfb1b3eff261e, 0x00e40d5a2a2a908e,
                    0x006ee0d31a3bd886, 0x00e25f3700f434da, 0x0071fac33b5b4d12, 0x0017f0b52700eee9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002d56cd87a0490e, 0x00a3946b7f5cfde9, 0x00a36620d48e9010, 0x008c2774cf157297,
                    0x00bff8d89c7b8883, 0x00e175df9f852878, 0x005f2b17da68046c, 0x0081b6e5b96688e3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00db5f883dfe0ef2, 0x0076cb60f1f5032e, 0x003b469d79d0fcd6, 0x009fa5a81e3a94c7,
                    0x00c29ff5690d0cad, 0x008026194dc6f595, 0x008815fce1aaaedd, 0x0030e297288a8aee,
                ]),
            },
            // 2·256^46·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004ee08a34fa39ec, 0x002f7165b7b1f59a, 0x00b93c08e76ce4a7, 0x002f2baec6465e2a,
                    0x002eaa6c844b6e9a, 0x0009e62e7991bc22, 0x003061c590d390a5, 0x004d60a452b08287,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001146f77c005d22, 0x004d31f1439f11fe, 0x00e17e3d702b65a4, 0x00f2bb12f44a0c63,
                    0x00628a045246ee02, 0x00c6cb72a85c243e, 0x00caea9c504622e0, 0x0056f9a325b8db93,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0082caaddfcbb852, 0x001da013e00442dc, 0x001dc54cf0b48a3a, 0x00ba335f3607e449,
                    0x00067ad9137fe1b7, 0x00222f40eb5cad85, 0x0095e64f422ab722, 0x00e51862f69475bf,
                ]),
            },
            // 3·256^46·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bba626030c5d2f, 0x00e8c2e169927ea4, 0x0021c205740e5432, 0x0066b3b76028ad1e,
                    0x00f2340331ae2ce9, 0x00bacb69f5bfabe2, 0x00df4f25e0ce4569, 0x007e843615799393,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0016a7b2e1aca454, 0x005edb2ab6b59a68, 0x005e4c52ab11468d, 0x00c3b40a37d43a72,
                    0x003e7e2fe4f0548a, 0x00288f676d03cc52, 0x009663687c6d63fb, 0x00d1a18db1294991,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00af190ce1fc6d3f, 0x00a8d7721b25306f, 0x003a54c46e02b1cc, 0x005e626a73dc1b29,
                    0x006fe8b55a753647, 0x0084d7c136ba6746, 0x007edf5f18e69f3a, 0x00bed6aa0853151f,
                ]),
            },
            // 4·256^46·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c49303555f1837, 0x003dacc34f6eb080, 0x00025328a79a02f6, 0x001bc6cf95b0e952,
                    0x009ce60eb9a7c2d8, 0x002afa47a63e604c, 0x00a80df95345ed0c, 0x00c10920ac704df1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c15f479e2ec0f0, 0x00ebcf6e7e218497, 0x005d1f5b972f1514, 0x000b810315ccdb64,
                    0x0093f68ec9ad1d29, 0x009d2a81b8da2bb5, 0x006b5e3b32450cbe, 0x00ed8608632affc7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0009f52525f01fb6, 0x009455222ee556aa, 0x00ddfe8fcc1cc5cc, 0x006d114f2006089b,
                    0x00d173826e02de61, 0x007da8f1217c8370, 0x00bac05ef008820d, 0x004f09f9b1f83c0f,
                ]),
            },
            // 5·256^46·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0024de31d7b36b46, 0x000a520278eec8cb, 0x00b5e2ef5e7ce4e9, 0x00370c06ba8a32ab,
                    0x007ea20b65cb6278, 0x0042aa79d8a78965, 0x0045e5d54f9a8604, 0x00683f2122d1f7de,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00263fc4e82d4ef0, 0x009a1f127b00ee18, 0x00909668d2a9f53e, 0x00c6785083f91d9a,
                    0x0016a421d49ae3ef, 0x0013f4952b7bd168, 0x0010e1f0384478ac, 0x0016e7e12c3e026c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bf12011489ae5c, 0x00d5a0be0aee8bed, 0x000b53fb6a1233c4, 0x009f5378bcf01474,
                    0x00cb03c80c09b68e, 0x00ff7c6bc4f11fd8, 0x0018992669cea455, 0x0091c5b1fa797cd7,
                ]),
            },
            // 6·256^46·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d36b40a7968010, 0x008d5d9a076ec970, 0x00afac1379e918c4, 0x0061ae4887901668,
                    0x004b3666febfbdfb, 0x006eaed5e730585c, 0x00521adb78e8a839, 0x002807b07369565f,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0079abbb6f046208, 0x00b21a642026683d, 0x008365b4e1d9af93, 0x00e1615dc15e3cc0,
                    0x00e98e38fff7f65a, 0x0092dcff64706146, 0x007f751ac3625184, 0x00f4d2d67fec3d12,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0019824786b8e632, 0x005e30393511b4ac, 0x00b9ca21c022598c, 0x0087c73bb08b2ff7,
                    0x00d4d7699a6167b0, 0x007831fa1ec35586, 0x005538ba3e4dbbea, 0x00d023718f572f82,
                ]),
            },
            // 7·256^46·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00820626bea47a72, 0x0090fdc3b8751d5e, 0x00ac8275fda40efc, 0x00afe8653710beba,
                    0x0057d19cd033f67f, 0x00ee5b5ca7cc8a8a, 0x00c1767424ab940b, 0x001050272abc12b6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dfb6d6020da3ca, 0x00d4f0feb919d2e7, 0x00cf01a9bb440691, 0x00f2e0543afbe85c,
                    0x00d838296ba95195, 0x00b5f54c74b4c5e2, 0x0070561050c2941f, 0x00e8adab075b4f11,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0080b6a08fa1655a, 0x0021158d3e26003c, 0x00dc749ebb270530, 0x0005193348d631d5,
                    0x001330a052bab9b8, 0x0079080c4534fc3f, 0x0046368e80db6109, 0x00f0a96e31cbe1e1,
                ]),
            },
            // 8·256^46·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0085c4297b6191c7, 0x0022e1b8b091d3b9, 0x00e1fe02de4505f2, 0x00b4ad09904e97bf,
                    0x00f7fdec963e1a74, 0x0030744c36fbc216, 0x00a1358df846faf8, 0x00853f3ac165d8d1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x004802bb0fb00029, 0x007fdec21cb75a7c, 0x005f2377ef99d268, 0x00def89c9c775bcb,
                    0x003a7b03a55d843a, 0x001fcfe9b034b1f5, 0x000e0913a3ebded1, 0x00fa57169a4dc009,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000a395c48fb5e40, 0x0004ed66e629028d, 0x008bad17da6d7aee, 0x00c11fc5f4225822,
                    0x00e1f7a393aebb02, 0x00f5920247a1940f, 0x00f955c66496db50, 0x0074eee891ffaa2f,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^47·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002d2fd21bb06238, 0x006e2cf09c672d4d, 0x00670bd1413ca39b, 0x0011076ea6045d62,
                    0x0040db37cd522993, 0x005e00d558422491, 0x001d44c78d1b6978, 0x00302f9f8684e665,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e1f9542e4659ac, 0x00ff528c3b6f1887, 0x0047584b7e55b2d1, 0x00cac5ef733326a8,
                    0x00d5d074b2e77668, 0x0068ed2f74b3dd39, 0x00d3f0bfa58364ed, 0x00addfd8af810482,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e2a5e4afb3fe9a, 0x00b9c9c81b3fe710, 0x008724c920349845, 0x00a08d03dbaa0697,
                    0x0062439275b3db41, 0x008f21d657199ca3, 0x002a62d8d82396de, 0x00c755d552ca78de,
                ]),
            },
            // 2·256^47·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b00baf255e5f3e, 0x00836c6879fefafc, 0x009516877d2c0078, 0x0046f9e3818cbc97,
                    0x0010da360fe96f61, 0x00c12166f904f2cc, 0x00f0cbf93017bf1e, 0x00edd4c4149ba39a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001adea168990c3e, 0x004c0afc2c9962e1, 0x00f09ed64a776f80, 0x0052b8942b78d570,
                    0x0058a9762b11b318, 0x0024d310c044807b, 0x00679e341b9a36e6, 0x0069cc695e6d8e2d,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008ebb8b57f858c2, 0x00db991d9ccb8e2f, 0x005e058bb2db1ab2, 0x005dfa5a206397eb,
                    0x00c47d5032334c3d, 0x00a443a693f1d704, 0x00ef16e0340bfdfd, 0x00a8149ec22a2abc,
                ]),
            },
            // 3·256^47·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0059b550bb162b8a, 0x002353986d9f3fa0, 0x009839588338620e, 0x00d8a66d80b8cd47,
                    0x004d43a4c20fa299, 0x0061da964a014d91, 0x009ca077b545048f, 0x00f500a637fe57e8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0011719b274107da, 0x00013df0c73e728e, 0x001f41b3e20b21a1, 0x00a92c62f129de6f,
                    0x00327c3ca228eb8f, 0x002ce730fc35bf25, 0x006d17420f06fe04, 0x003e199fe97ad6e2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003889ea97eb4c64, 0x005bdb8011b5acb3, 0x00b72060103ee326, 0x004272083e45bd25,
                    0x005f71870accf67f, 0x0030c66af7fd97e0, 0x001e1ac586bd74e8, 0x003b3f399828181c,
                ]),
            },
            // 4·256^47·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003e3398eef33620, 0x00f1fdab6f005679, 0x00c408fae3085404, 0x0059f96095e945f4,
                    0x000f1c16916aa0cb, 0x00af6b8650b4f3db, 0x009feacd3e2ea6e8, 0x0050ba98591cc636,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005b241b8f247fd4, 0x009638b9548517d9, 0x002c1fce0f198d72, 0x00075c8e669f4d53,
                    0x001a51e9bceb3edf, 0x00cb35b64bffca3c, 0x00379f6b0cb2fd75, 0x00050bcff593982f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00f7a3313fda9baf, 0x00edd2f3b3625785, 0x0079e2b6a66b7591, 0x003007343f0f6aa1,
                    0x009d796f4538896e, 0x00fad1db8e6906d6, 0x0009ce8e5fe4951c, 0x00e4bd785e088196,
                ]),
            },
            // 5·256^47·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008f8e5d89fccb6b, 0x0040379073b40682, 0x0075c34b18eab212, 0x00fbf67656d23965,
                    0x00d3c76bcb1c87cf, 0x00267ca8e6aa5d2e, 0x006db0436e5b77c9, 0x00ba139f03a417a6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00dd8614b7b744b1, 0x00537158e01ea8dc, 0x00c715afec9cb523, 0x001add234e9b8aae,
                    0x00eb8985701e5b7c, 0x00cd0ae6831f6fae, 0x00661763d9023184, 0x00ccb437501e3cf2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0068ae1a5d10c3ab, 0x002d389986c00b73, 0x00f89154d0f2077d, 0x006e9b306328e56b,
                    0x00cc6cf3b3ebeb45, 0x00678ca51d512cf1, 0x004092701f926d88, 0x0027a94f7a094753,
                ]),
            },
            // 6·256^47·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0096cbc97907cd94, 0x00fb584d3dd3d1eb, 0x00ed2203c799c568, 0x00b9368c05716fb1,
                    0x002d04eeddcff4c8, 0x00e8838e3858b5b8, 0x001ddba05703e3f0, 0x00ab4c03ce11d970,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00fb3f565071b46a, 0x00457a3cad887aed, 0x00b4b3756194497f, 0x007eea8d32870c4f,
                    0x00b3a87834a08700, 0x00c553df95d59703, 0x00a5328c7cd7625f, 0x0083342bf7017255,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0042cf1428db27d9, 0x009d6cd326921b46, 0x0064b028f02783ca, 0x00408001eecd7723,
                    0x00048969d6b3a29a, 0x002fcc9b6697d167, 0x00f348cf41c36780, 0x005a2c2e18dfbbeb,
                ]),
            },
            // 7·256^47·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0063ed79801e01fb, 0x00eb28cb424f804c, 0x00acecc438757ddf, 0x00e20f5c23c78a44,
                    0x0024f5ba86de51dd, 0x004b4da93cd7e3c2, 0x00de0509766d5b4d, 0x001d8b874239b8f6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0090408e2967e6be, 0x006c595124e57185, 0x006968cd9954a61d, 0x0050e24e7f74cace,
                    0x007f4b844e4bd2bc, 0x004f7207b6fb5057, 0x00e54f37f521701d, 0x00e51bee465b53f5,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007ea9efcb9c517e, 0x00479654ce01cae8, 0x006333bca7040531, 0x00051c5f0028d675,
                    0x0068e9b746161817, 0x00ca89175deeed4a, 0x001a8ed1747b0ce1, 0x009a22eb399fbd4c,
                ]),
            },
            // 8·256^47·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00339d08a5e4ea84, 0x00c7b942bd63e5e5, 0x00731b2e0ba164fe, 0x00796e119e9acb41,
                    0x00a6753d796411c0, 0x0026accfafaefab5, 0x00ad7bfcb74f09cc, 0x00d7904c6e2a400b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ec7a33a766e0b6, 0x00ae5e9651369ca4, 0x004235d308dec6e4, 0x0083cf26b9b17f4a,
                    0x007949bb9e716e57, 0x00658715ecb7096c, 0x00348d15424df462, 0x006ec33f593337c0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002523ec41000f0d, 0x001909bb85cabcb5, 0x001d219fa257c13e, 0x00211610063a8e1f,
                    0x00f6fce94eec9ab6, 0x004c6e2168f3e904, 0x00b767b6cabf4f72, 0x005b8006ff111746,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^48·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001988656464c844, 0x007081cdd83f895e, 0x00200b91a013698e, 0x009ac0403901cd34,
                    0x0077a00167efaa8a, 0x004e5298afed15bd, 0x005e389aaa1bca14, 0x00720d89a6efff5d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002b14733018baff, 0x00db5165c14b23a5, 0x00fc92e1b8e5c5a1, 0x00d7f2e45b87ab05,
                    0x00cb90b98fc35f3b, 0x004d39ab6cad47de, 0x009635cdcdf622a7, 0x000c37f57b6a8900,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003bbef78dc9845e, 0x00fbc6e2f73b266c, 0x00e9076a4877090b, 0x00f81accaf2cbeb3,
                    0x004f59e06f52dc9c, 0x002c58a8faf302e4, 0x009226cfdd24eee1, 0x00748f1cde6c8a35,
                ]),
            },
            // 2·256^48·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000bf8b97baa3915, 0x009eed412192027b, 0x00a3efb9e9cd0c95, 0x00206b623297dfad,
                    0x00b17aa640ed7421, 0x005f26c8294bcde0, 0x00d63cf8f3deb980, 0x008c0dae76ab89eb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x002906dd169a4fae, 0x00d109f969026707, 0x00a2450c47754084, 0x00b4bb252ca53492,
                    0x0030262e4f672be5, 0x004543942c34f20a, 0x009a2f23e7ae74df, 0x005b867c1ecdf744,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00da4dd8736e7ab8, 0x00880f6bb335e89b, 0x00965a04d94575d9, 0x00b9047fb37b1c89,
                    0x00ec580e7550cb27, 0x00f83942836a721d, 0x00c2b8c31835d158, 0x00b202c0ab20b7c2,
                ]),
            },
            // 3·256^48·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003a8df1c24121cc, 0x000ce98e4f0b50fd, 0x0041d22a016c6815, 0x0025459aa9d4eb66,
                    0x0014ad0b0259f720, 0x00c5a774fa72792b, 0x00a64204e1ebcc57, 0x00eccc635c73026c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001c8e2f6a97edb2, 0x0087537a4858dd24, 0x00e5bc8e1ea001c8, 0x00654a2f80e0629b,
                    0x00a9b785c1e44b60, 0x000231aa48602af8, 0x005bd9fa5ed25900, 0x00b133506bf41b71,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00554e3348226d49, 0x0092cd7f9f653f11, 0x00992bc3a5f56708, 0x00786883cc7c8a3c,
                    0x003614cfe277636b, 0x00a81410d2810ae9, 0x007a15bb13c9e082, 0x0006e48c3b40907b,
                ]),
            },
            // 4·256^48·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0063453225adce46, 0x00a00e40556efcce, 0x00a170063768f405, 0x0036ce9059cc795f,
                    0x005fb0ac239dd0e4, 0x00e0280adfb9ccb8, 0x0029bab297dbcd57, 0x00f652c425f4946a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00034c5cf810f03b, 0x00bbc55a3c4885bb, 0x00e2bce265dcfbf1, 0x00103b18f7b1ad1a,
                    0x009f11176f765d77, 0x003f5fb395c660e7, 0x002c1dd58ed9be38, 0x00f2cffad5e0a0f1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e3ecd38374b1b9, 0x0029398bfbe6c8fc, 0x00b0b77d0d25e877, 0x00098c1b164b7ffa,
                    0x004be3b883789f0b, 0x0068c6709e2460e7, 0x00d0795e8fb647d0, 0x00528de28fb7cf74,
                ]),
            },
            // 5·256^48·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004643a528ce660e, 0x008d773e480619b5, 0x000e404c9936ee3b, 0x0056d061e5ebcf1c,
                    0x0025124f7fcb27c7, 0x0034702c29d6dd41, 0x004c7e8c97641947, 0x0026099f3e3de7ed,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009650141ef5ef12, 0x00a427739d91e787, 0x0076c145f3f78f01, 0x00161bf6b95b28d9,
                    0x00b98c26d6c9ebf8, 0x001486534e3c5ec1, 0x004ab3e58e623234, 0x000355b2c238af2b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00364e207392853c, 0x00d2a74906022cd2, 0x004e9a523523d96c, 0x00ef078b95780856,
                    0x004bd9ce33a4a8a5, 0x00aedf266dadc1b9, 0x00dce155d5e7002b, 0x002fb618b8ca96b7,
                ]),
            },
            // 6·256^48·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00066e0f7691641a, 0x00c6b2b7a800053a, 0x002cb4e411c46749, 0x004320102b66928f,
                    0x00d3436d38a47b9b, 0x00084591acec0c59, 0x005e4fec29505ac8, 0x000cc134f31cabac,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00234c685d2529b9, 0x003d555c3817d33f, 0x00f420f789e3c35d, 0x001fddbc51e3b3ce,
                    0x00ea00b06bfd708c, 0x0097783d821e950d, 0x002df8cf8b739ce2, 0x00eeb70d47d6b86e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x004a7b25cff91544, 0x00e6b841108668f9, 0x0000c8456f2443c8, 0x00ca8010795d016c,
                    0x00c9146865a34cfc, 0x007bdfd1e1b206c4, 0x00fa53cfd6f3a2b5, 0x0095947f0c257d23,
                ]),
            },
            // 7·256^48·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00141a7c57899041, 0x00922f1785ae069a, 0x008f176d12b0e1b6, 0x00236dda9b15d5d2,
                    0x0071da5c41484a90, 0x00809c1f21528ba2, 0x0085472e4e5e4daa, 0x0095af14fc0199bb,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007821893f2d7503, 0x0001b6a0726749e4, 0x003195a6a0b2e82d, 0x004a61d7498ecba7,
                    0x0006c7660e5ba95f, 0x00733591ea098744, 0x0009201970ee1f8e, 0x0055e6af509a9f2f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00494117cd2416e2, 0x00bd9cfff78ef77b, 0x00431a1a517d704f, 0x00dfa2d68377a968,
                    0x0083a97efb27137d, 0x00424621d43fd7dc, 0x007d1f23b1c222ac, 0x00476de871ac84ff,
                ]),
            },
            // 8·256^48·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00bcb1d8ae93f86d, 0x00b0e43f27552423, 0x00d85598600e2d02, 0x003bed301944d30f,
                    0x00a2c6367e3634e5, 0x00c417b475f5a5b4, 0x001c60f7aab80da2, 0x0053150f1de8f292,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f666e711c78729, 0x0042107d6b54e3ee, 0x00f428fbbd1869fa, 0x001905b1d5dc3f75,
                    0x0040c47191a257bf, 0x0063fc077a6a9410, 0x00cec2c96ce52175, 0x000fd8def3dfac9f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00929b75cce380cb, 0x006ca59bb77af91b, 0x001322fece6426cc, 0x0099dcedef490f1f,
                    0x0045f2cfd29fe42b, 0x00cc368709df0ee0, 0x0054fb63987d689d, 0x00836736d88911ab,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^49·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00325b4d0db0632a, 0x003ccc31ceccb177, 0x00fc1535fa0c70ad, 0x002d5cd291ac0d44,
                    0x00e4b91600b2e2b1, 0x00d2d5048025c5dd, 0x00d520bf23007c8e, 0x008aff7b0063de72,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ef27dba5d695e8, 0x00751a3a72ee867b, 0x00195373de0df852, 0x0005e96329f1e1ac,
                    0x0071dd2218f51f5e, 0x00b31dad0981eff4, 0x00e8004d27731bb0, 0x00506fa59aaa82f2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005e976d39c00d6e, 0x00ed02360833fc52, 0x00178d5e00fcf9c8, 0x000c9702ab37e483,
                    0x00a15806d1444602, 0x00358b9cf423aa9f, 0x006627c1f6f1e197, 0x00d37b4e5a894974,
                ]),
            },
            // 2·256^49·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000007656dc8a1f3, 0x006cede15809e812, 0x009b68f756e8586d, 0x00824782bace0a8b,
                    0x00a6fe98b50d6713, 0x007381b9dcbcea61, 0x00b4566c7b2b051c, 0x005a16f07ae0f41e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x000adbe36ac090b3, 0x0016973731480431, 0x0001b6fe1ef1310e, 0x00f273cc4eb52fd3,
                    0x00bb598e9b26310c, 0x00afa5c09ec1b778, 0x004a392193111a36, 0x00c566b3ea375b80,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00f4272412e00f4e, 0x00aca54f499b4a5e, 0x009b214e269489b2, 0x004167798ea8e350,
                    0x005d532b497e962c, 0x006e4034592e0b00, 0x009e7935736b330e, 0x00ef9a9b9a07314f,
                ]),
            },
            // 3·256^49·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0057514b554e0911, 0x000b94e62ef8fa84, 0x004f640fe39ae82d, 0x00329aae4f4894f6,
                    0x002bcc23209e786d, 0x00cff9f7965b8ef3, 0x00cae45bced3e88e, 0x00cbb4367a91b85a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00742ddbf16ebb0a, 0x00de90062041d2e9, 0x00c571781a1e785c, 0x00f620d161ee2a87,
                    0x00593332f3bfaf29, 0x00fcbd802d847d99, 0x003e61957b23de0f, 0x00277b340c48e1e0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a7f31d3e4d1139, 0x00b2d97b0a169a19, 0x007d43eb10c58928, 0x0013231fcf5b41a3,
                    0x00303d749e722308, 0x00d62cc1168196e0, 0x0039bd3ab104e5de, 0x00770c0ce7ab431d,
                ]),
            },
            // 4·256^49·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e60e86874ab2ca, 0x0085f04f44c671ba, 0x004abc6df8e604cb, 0x00128048993f7407,
                    0x0043af043500a8e9, 0x00709677066d2bf1, 0x001d601e1ac01028, 0x00805cdff0c144c2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b4100680016d57, 0x00cf497eefe1f064, 0x00dd64bd42fbc10d, 0x0049f37f06b15b6e,
                    0x008ee2ba1cc42809, 0x00a35a0bd5b71608, 0x006d173e1b8be891, 0x00f3752b52a619e6,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0036fafd4f74d315, 0x00bd28bd73ac95d4, 0x007376a86125dc7e, 0x00f8bd12b62e479f,
                    0x00a4ba3f3854a1b2, 0x00f4d39acf064049, 0x007478fd858e2c45, 0x008ff3ea43411894,
                ]),
            },
            // 5·256^49·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0095903c101ae1ed, 0x00e2e23da7bc94e1, 0x000f6d7daa07ec3b, 0x00d4ef34569dd028,
                    0x00f8a90da63d449f, 0x00b91018cda65285, 0x0087cde9b87e15be, 0x009e4555c2434555,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00d2e62c6ca7c32e, 0x001c5e3bdeccc645, 0x004110e2a9fda2b4, 0x0068b68d20ec2f98,
                    0x00856c46306b4ae2, 0x002e19085e983bfa, 0x0058ecf492d4ce66, 0x001c4c7c2c529d7c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ef9be7840709f3, 0x0087b4cad86aeeb1, 0x0013281d9272cb30, 0x004b1f99f156a092,
                    0x00df3cc399c466fe, 0x001a3be415375b97, 0x00e49cc5f0ba6272, 0x00b5c61d40b5a56d,
                ]),
            },
            // 6·256^49·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c06ab596ef8e50, 0x00156e1719f2ea7a, 0x0001f14f0acf45a8, 0x008457376a1ea746,
                    0x0037686a0347ae87, 0x00e4494a2750f1a2, 0x00878b877fb889e9, 0x00c331428d6acfcf,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0062e5b3839a2186, 0x003d7c6003a0629c, 0x004c7fe232d3dbdb, 0x009b4f85196e2bc8,
                    0x00f6cca5a3e73de1, 0x00d2820e3ae3842a, 0x00b6581bb3c5803f, 0x00847bbd58b27f12,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a8ec8cee815abf, 0x00fc4e31e5d0da7d, 0x009fe7c3b3b7ef52, 0x00965652bdba0c79,
                    0x00712358414a3a07, 0x00e017aa73717f5a, 0x00051223531da085, 0x0048456c0fb9571f,
                ]),
            },
            // 7·256^49·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c72cf1483abc93, 0x0086ac87a010f7d5, 0x003724f2e29349ca, 0x00e1fb29d1ff4222,
                    0x00ad9f27c4407d25, 0x00dcd3a19a186cdd, 0x00abd9ec2dd58dc9, 0x00f9c084a75562cf,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003601cc7d4bd9d9, 0x0088617f46b84776, 0x00cd36c5c1d2647e, 0x0032fb2deb63dd05,
                    0x006c058c674b06f6, 0x0025e69df3a2643f, 0x008ef57165f8ee44, 0x00c6da8297f8df1c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x005a30010d6923ee, 0x008b484a898501cc, 0x0041b5f95a93058b, 0x00c58ef854065504,
                    0x00813857dc5f79fe, 0x0094b74186469baf, 0x00d99e937121ca00, 0x0096882bd23d5b01,
                ]),
            },
            // 8·256^49·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00cc1a9b1a242b6a, 0x005db09eed9e5b51, 0x006490a4cf8c43a6, 0x00db165e98f80962,
                    0x008177d50343381c, 0x0065b09396d4c179, 0x00272a75c9ff3ec9, 0x00a142b3d25e71ae,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c7d4aa042feed4, 0x008f135fa24a0939, 0x0076a259ff0a051a, 0x00789d9cce8e174d,
                    0x00849f976ebb5e26, 0x00e5c71c37c08c20, 0x00bb91bf761f611c, 0x0024e22d47e89df3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0026715a6b20a872, 0x00a575a14abf8bea, 0x00594d5aa97705fd, 0x002af9524fec009c,
                    0x00c226a1b8bf3500, 0x00bc2d1f601912d3, 0x00bd6dab42083fe9, 0x00aa014544ae1477,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^50·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0000f7f868a59b75, 0x003c64704ba2141a, 0x0093051ab1822565, 0x0045a3c8d580cb27,
                    0x00eb5111222b1589, 0x004c777cf7518536, 0x00d1af8b83d28b60, 0x00f33e3cfadba5b9,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006d6b80675f247d, 0x00d40598e16c2f21, 0x00528cdfdccdc951, 0x007b94cd199a9105,
                    0x00b9d8290d3105c3, 0x0030d5e70253af83, 0x00946d85286dc78c, 0x00de5d0ffb302649,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00254cf7fb9d0ec2, 0x00f01f449092ce8b, 0x009a2d51eecbfd4a, 0x006dd8f458aeee4f,
                    0x003a5d3161a6b5ae, 0x00532421b8f89544, 0x0097cd80d80b4086, 0x00a16a83cac60d76,
                ]),
            },
            // 2·256^50·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0055470f9a6da629, 0x002de42d9ea2a1ed, 0x00771176722cc85f, 0x00ce04e6cf1d98c6,
                    0x0083cfde92e4fbad, 0x00c0469ff6b238d4, 0x00eae33b7d46c4d3, 0x0068a968b5b98ea8,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006de761599bb5a8, 0x00f15aff76f6715e, 0x003ac1154b502425, 0x00e5996afdd6f364,
                    0x0058ad5df1888f8b, 0x00922f19d2e6fdbc, 0x003741d6fe8e6a17, 0x00543bdfac42c545,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d0889cf7713948, 0x00fbf652d61807cf, 0x005429095f57820b, 0x0033a7ea5aed7ba2,
                    0x00bc82037f0102b5, 0x00aa6c0ed3fe7d7e, 0x00a4ddcea0f383e2, 0x0069b17592e10dbd,
                ]),
            },
            // 3·256^50·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002f8660e22ff3f5, 0x00c56b922b24add7, 0x00129d5668085e32, 0x00fc788c9aed50ea,
                    0x0069d49af6180b4f, 0x0042ddb0f4cc42b5, 0x0073acc87a9ce7da, 0x00a95554b3fe4580,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005cd762e2d6f129, 0x0035c22ed540a076, 0x008787917e3dff50, 0x00718da0eb0f5788,
                    0x00c3f30941113044, 0x003a755ca3466304, 0x0010da5fb60f5a61, 0x00c04af5b1ab0ff0,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00cc4341c0a2076d, 0x0088bce2dae5f8a0, 0x0067781166c98fc3, 0x003526554d54630b,
                    0x00971e2e877a6271, 0x0037fe266e32077e, 0x002c2c5c274eead9, 0x002850c520ddf1e2,
                ]),
            },
            // 4·256^50·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000a349ac74fc229, 0x00ab443d1b52ff6d, 0x00649c83e61ef84a, 0x002cd90b10e1af76,
                    0x00b42bdfb64561a5, 0x00d8b4fe57390f25, 0x00bd9917d4be0b64, 0x0071c52c2ca0b132,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ff539d67c3127e, 0x00f27e66403cae33, 0x001a433fb29c08b5, 0x00bef9fd527a8b86,
                    0x0042cfccaa480c9a, 0x006d1959cd6ecb4e, 0x00ee5e957d3bd45c, 0x007d7ddafaaa80ad,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x000958ea1c08a9a5, 0x00f75f3acc790183, 0x003b2c6a67bc80dc, 0x00e53d676e72fef5,
                    0x005d03f53495feb5, 0x00118971113eaace, 0x009b7042e47d48f8, 0x0078804dce787b0c,
                ]),
            },
            // 5·256^50·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ff84fd7a219114, 0x00fc6090df6c866e, 0x00244c28c8ab561b, 0x0099cf2a6523b34a,
                    0x0089f84ae82cbd86, 0x003ce1c46767d451, 0x002bc5aea38053a8, 0x00bf069aaa26f6d3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0055c8b667cefbdd, 0x00b053c6a2d5ebd9, 0x001f658b757444cb, 0x000792c5eb62c3a2,
                    0x003d9a26d3439757, 0x00b8aab59db8f132, 0x0014ff7a591cef43, 0x002ce5353f7721e7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bcca6b249db91a, 0x00b50ca857ef2d44, 0x00f6214d70778cce, 0x00aaaa358e5b7216,
                    0x007042751324dde5, 0x00f0b1002a380dab, 0x00faadcadada1003, 0x00a52928a76f405d,
                ]),
            },
            // 6·256^50·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0062a01b7fac14f4, 0x004b8d82e08f8840, 0x0093c5525721ca09, 0x00a8764ee3f1dc13,
                    0x003ff1ee5c7ede5d, 0x002481a06dd4baa7, 0x0067b34ca914123b, 0x00ce7a39d61b70c3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x009d587ecea5c3ab, 0x0076616d783a10ac, 0x008027d28c4be78c, 0x005731bd7540c0c6,
                    0x007cab49cf5bd28f, 0x00941cab96565a57, 0x00559fd0bb1cca4e, 0x0034b3c2ffff0927,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x007979335e2188fd, 0x0065ec1b435b356b, 0x00f9e4d4b0cb1a3c, 0x004fda2eef2996e9,
                    0x008a426e114cd596, 0x000c850c2ffe0b63, 0x005b2c83dab9f66e, 0x001572e8ea5a9961,
                ]),
            },
            // 7·256^50·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x003a8e7d64556268, 0x0030033267f951c7, 0x0051045136fd5591, 0x00befdcda6df097e,
                    0x00a0bce40fa034b9, 0x007dd112c3cef571, 0x00501c24c4c35c49, 0x00e3ef7d5e21a2a6,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00881f8e7baef7a9, 0x00d1d7e6f1daa32d, 0x0095cfebdc4d0fef, 0x00cec85cc6eb2873,
                    0x00db575e7c7c8032, 0x009c840f355e9853, 0x00845264fdb92385, 0x0018901d7a2d15b1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00061a77d88433dc, 0x00e9b2340fe8a62c, 0x00aac26a3e858130, 0x00531ea96e24a9c3,
                    0x00501ef4b12df01f, 0x00cce154ce28c590, 0x00c15156f71f64aa, 0x008dd2f9456a93c4,
                ]),
            },
            // 8·256^50·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x009134985ebcbc52, 0x00ccd0716241690a, 0x0084c8a78057e844, 0x0066734d0360fb13,
                    0x00ab24b31bbff79c, 0x00ddd96b32999cce, 0x0022428a34a8ecb5, 0x008cb5a3f2e4d950,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0046c6b098501e76, 0x007c63d731737d4c, 0x0083a94556d8fe2d, 0x00a9e10e42c9a1a8,
                    0x00a24390123a4d2e, 0x007c9e834411a0a3, 0x00d8b9c372d5bf1a, 0x0009eea587c3b5d4,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00916838ce477b48, 0x00ea536ac5b48f9e, 0x0028cc49f45ac077, 0x00d0ea0bb377dd6f,
                    0x006033ad1257837a, 0x00f7e7cd7ff1e47f, 0x00ab3679b64336db, 0x007bf1f1f7b1ae97,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^51·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0032a77b2129c4f4, 0x00d714faceb21acf, 0x00ee16367ff7aa9c, 0x00b7b3e09e511e9e,
                    0x002ac68ca18023ad, 0x00b02783a4285f04, 0x00d402534606ba56, 0x00d25dd593d531af,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0042cea3bec199e2, 0x00a4b0a721fffa20, 0x0016e67f32c1cece, 0x00806ec54abad3cc,
                    0x00af53f76674b0d0, 0x009537ef0c365eab, 0x0068239ce6be2dfb, 0x005a363dd5cc9476,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001154b2a41d271c, 0x0046ecb8e1d58f61, 0x00ff59359c5843c8, 0x0088a104c1c9caa5,
                    0x00b03d55203ce6fa, 0x000cc954a29fad0c, 0x00b893d83142083c, 0x000c455673828c60,
                ]),
            },
            // 2·256^51·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002104fd921359e8, 0x00138dabb72c217f, 0x00d5b1420ced8e4d, 0x0022182287f6dc47,
                    0x006111deb1f6cef5, 0x00e90b7274cae163, 0x00bc9a510e90ff9b, 0x003b8f9be0803463,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b891779d3a87dc, 0x00e28ef91871e0cd, 0x005db34daaa0e6f6, 0x0037c3b5b4f19656,
                    0x0015ebd526e2011d, 0x000d9c7fe7416b6c, 0x001ded9ef4ba97c3, 0x00f66d95fdd931b2,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0046f2b9d1bf658f, 0x00eebe1d5abe3cca, 0x008595be42e3fb57, 0x003762eb3a717d77,
                    0x004986535f3ef3bb, 0x00c64497b0d52013, 0x00204a3ef1ff3350, 0x008c55eedf1b30f5,
                ]),
            },
            // 3·256^51·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x001d74466e92d333, 0x00301eca5d1efd85, 0x008847e2103c239e, 0x0045a4eb3848b017,
                    0x0037b265c606bad4, 0x002092edb20c1a6f, 0x00c2302a327b8967, 0x00785f7358820bd4,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x006ceb17fbf77fc6, 0x002df95c34dbc116, 0x0015f771996808d7, 0x005400df4d757284,
                    0x002828bb5a4c1a84, 0x00c124f5fa0768f3, 0x008ffdce4bf26dcb, 0x00c302b235eb2b6b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001ea7932e60d855, 0x005102505114ee52, 0x007aa457bb3e5a76, 0x0053cb745d33267c,
                    0x002fdea5dc9c2f2b, 0x0068f01d92ab8caf, 0x006349355f564ee1, 0x002a9192f3568ffb,
                ]),
            },
            // 4·256^51·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00d53067637339d5, 0x00a8daa5c1a5c343, 0x00c781aebf9dbc0e, 0x00b901f8d5d499f3,
                    0x006f1ed9cffe1efa, 0x006f186eeca2ab72, 0x0029f654894666ef, 0x00de7a4490c3627d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0098d3dbc7b7b022, 0x0010bcf1c1e51749, 0x008b4f8b6b6d6173, 0x00761a60cc4e1328,
                    0x0050c9a545a31d10, 0x009bd3706fa55f6a, 0x00913e998e0ba446, 0x00feb8ea6a6e3317,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0058a5823b03f88b, 0x00721ac980d192ea, 0x00b79ad1e07621d6, 0x00fa47e19a5583ed,
                    0x0093b28942b74582, 0x00add44af84f86d7, 0x00b278c88bda47dc, 0x00a3a194a786a9da,
                ]),
            },
            // 5·256^51·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c5a89ca436895a, 0x00aead26735db767, 0x00d444a51945ec15, 0x0038f7271ff10084,
                    0x000ce5f304e73e15, 0x00b4bea86ab46874, 0x00f8a97146674257, 0x00db85468c8cb960,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0092c49c3c13fde3, 0x007b10f499532df8, 0x00e862b1518db879, 0x001cbfe39fddbd40,
                    0x00c913649640bc98, 0x002af3896a2b35a0, 0x001cd76b10395d36, 0x00f5a1ec06d0852e,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x003240035220536f, 0x00a567a52c4733aa, 0x005a94c0cc635e3e, 0x0095d1395640be0e,
                    0x008cffae77a7fec8, 0x00618e3201e9a1fd, 0x00d657371bb55154, 0x00d2886b88463c04,
                ]),
            },
            // 6·256^51·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ae3ffbbffb6ee5, 0x006027e557ba3b7a, 0x00fe370f1487c153, 0x00b88fe01e6296a1,
                    0x00c78454afc35f3b, 0x00604976070bb562, 0x000a23c589dca374, 0x00785a989dffb9d7,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0031d51f7c66d325, 0x00e04779f0408ad4, 0x00c0d92e4f8a5cb7, 0x0082189d923de383,
                    0x004ac0b573eca112, 0x001e8468b5294882, 0x0022e73b5066d208, 0x00b9ce0eb37ef42b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008a6f12ac2085a3, 0x0005537b1dda061b, 0x0040790b1241e37c, 0x00397b86df24086c,
                    0x00fe97d2a860b798, 0x007494f04c9b0c47, 0x0087efb2b957a574, 0x003d0a2cdfd3cdfa,
                ]),
            },
            // 7·256^51·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b454c0012f7a63, 0x0055867ca7ccfa27, 0x00792017f04a186e, 0x001d723fc4b86c30,
                    0x00e689b73fc7cbe8, 0x00bcda5e88fd1bfd, 0x003b90aaf0afa1ab, 0x00778031006c276b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e992d39fa2d982, 0x00f894aaf545c621, 0x00d244a1870ef5a2, 0x0011387d65d7ad04,
                    0x00fe98f406a55046, 0x00ae17f2304cbba5, 0x00c8251cce12983d, 0x00aef8c729b96f03,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00e16c3f6b41e57e, 0x00c67ddb7b6e20ca, 0x0002130bac748e18, 0x005335a62dec8867,
                    0x00634ef9b24fcfec, 0x00ac4f34bb942056, 0x0073ac5fa860ff6b, 0x0082ad4679695328,
                ]),
            },
            // 8·256^51·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0007216b6db92d00, 0x00e96af3186a7a68, 0x0000f5620226fac0, 0x00a6aa4ca2ebe339,
                    0x00e4daa9823f026a, 0x003f7f4ab212ac3e, 0x00a6151d824c51c9, 0x0014009bf5abd9a1,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0092bba8f1ae5332, 0x009845b41139c943, 0x008560b5d1154b6e, 0x004129970232d4fa,
                    0x002545b519d8a1a7, 0x00b2e7162fd5d5f0, 0x001fbd16c81d07c5, 0x00ed02f957096f50,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002c7ec5bd114afb, 0x00c4af825aeb4d19, 0x003f09e91190932f, 0x005536f6809382b9,
                    0x00e7e43c8b8368e7, 0x00cda120b5c740d0, 0x00b4192b7325e0b4, 0x00ccbc4765110d71,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^52·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006a979aa9b0ce1f, 0x0005c619681da1bd, 0x00ebc839ab259d8f, 0x008d8067f2ef930a,
                    0x0007eaaef3b850ef, 0x005fb08fa97ce118, 0x00ab2494a688627b, 0x00c84e24e866f70c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00cecd8926d698b8, 0x006770fb0f4122a5, 0x00db630c0ca7849a, 0x00763ae0badd3522,
                    0x00ba64765c9d602c, 0x009b5f4c58cd3e88, 0x0075287c54d7bb58, 0x001de2e9ae78ed87,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00267f90465fb43b, 0x00edd6b7fb4b36ff, 0x00ffeff72bba00fd, 0x007653a41b166d16,
                    0x00c9083a51a530fe, 0x00e2a137829777cf, 0x00ed43e144a3a614, 0x005f150c954f32b5,
                ]),
            },
            // 2·256^52·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00397441a018d3c0, 0x004279e755b98b3f, 0x004c808bf20fc1f3, 0x0099f9dfb242a82a,
                    0x0035719a7952d34e, 0x003aea2df3eca6c1, 0x0062d7fbbd5503fd, 0x0055e8fd6c20695e,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x003a861e7de6d9ad, 0x00202ef850de0ea7, 0x0001304730d77ebd, 0x00fa5fb81f5ef1ee,
                    0x0021767cf951a4bc, 0x003f55f9c00b12db, 0x00d73d0b97b1d32c, 0x00dd0eb5675de9d9,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c34ed458576d51, 0x001dd9d13c7a6dc6, 0x004c8d34311409df, 0x008360b683de6a82,
                    0x002eea59e45676b1, 0x00046a844ced49f6, 0x0066effb7c436321, 0x0032c744f35c8a73,
                ]),
            },
            // 3·256^52·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x005f9ce04e5caf78, 0x00ceb8dc1a9f4ac2, 0x00d2f8415079d2d7, 0x00891258f9df9b3f,
                    0x0027e84c57bad6be, 0x0098deebf8da968c, 0x00742caaf49584cf, 0x005c420598203fca,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c7a235a99547d5, 0x00865ac51df061b7, 0x00796d88a2dd91a3, 0x0007992e4fab2427,
                    0x00ac09b8ccca236f, 0x00692bcb8b303147, 0x000cbdb445bf7358, 0x005e5dc07b8296a1,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x008f2ff3870fb35e, 0x00fa513c84e52288, 0x00b779816d1f61ea, 0x0097d489808f9d6e,
                    0x00e67b725456702b, 0x00dabff4e0a7ba53, 0x00ed568aaeb1b85d, 0x00846a25971370ae,
                ]),
            },
            // 4·256^52·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0042dc41f99d433f, 0x00df661a3c2c7e20, 0x008d1db1523de35d, 0x00a9107a181ff969,
                    0x00633e428aef53b4, 0x0092567f3ef120dd, 0x008bfafa3d617464, 0x008cee910b59e3c3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00604b24b69030d6, 0x005888431b9f3c00, 0x0060c65849a8c0b5, 0x002493eb06062cc8,
                    0x005267641a9085ec, 0x00524ce22f356f9b, 0x0039193b87bda76a, 0x00a3a47bd305917a,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a27e45c9ee3946, 0x00a40e00e924f820, 0x0008db167e69c27a, 0x00afde5e8ea09032,
                    0x00973807bda315e1, 0x006bee100e9b1199, 0x003e2c7a454dd2f0, 0x00ccea061b005f10,
                ]),
            },
            // 5·256^52·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x004bfd3ffec77419, 0x00254668152bcd92, 0x0086916639014052, 0x0035bde20de284f7,
                    0x002e9de1eb568d7d, 0x00433ba8d4c29190, 0x0034dd0d963b707a, 0x00c43f0d42ebb418,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007bac3f8643c59d, 0x0066a0f17b236d5b, 0x00dd97018b7c1af5, 0x0001063604c5c305,
                    0x00cbfae0be3fb8cb, 0x00e1f9978a357558, 0x00d3b4d5d5a2fb30, 0x0035e3620be9f7dc,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00f23425320203c1, 0x00b5dd1ad2e83029, 0x00bb26959d5faf49, 0x0022ef1123ad6eef,
                    0x00566f112690e3a5, 0x007773e8b78b628f, 0x003c22a982ffe623, 0x00c734bbe04ba0ba,
                ]),
            },
            // 6·256^52·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c2b9ad04c965d7, 0x0020847bf473b997, 0x00ffed3709b5c12e, 0x001444b0dcf516b6,
                    0x00a397f7c696a2b4, 0x005c34208ebf642f, 0x001177ab6f31f9cc, 0x00b5d02f683ae749,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0019169189cc3bcc, 0x005d90806924f0b2, 0x007df41f7e57e040, 0x009cbdb4e9e836e6,
                    0x0069bfdcd6334734, 0x008383197111c8df, 0x009655f41816038c, 0x0057ccfdbaaf2025,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002e0ef1bb88f5af, 0x007e8ff8c68913d7, 0x00e60cdf2e1113e5, 0x0058493da7175816,
                    0x00b0b5036d2a2b72, 0x00a5a6c5389d4136, 0x00f50ca2931d1376, 0x0027fe69537ef7bd,
                ]),
            },
            // 7·256^52·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e2c608f9d4692c, 0x0089986f694cf17e, 0x0020be69c158f8f7, 0x00cfe82c2ad76fe4,
                    0x00ef4e9dec265251, 0x007d67aa8a397f05, 0x00c091d8046adc57, 0x0061133960e60b14,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0007cbedbdc2c377, 0x005cfc0d3ec9401d, 0x002f224969121583, 0x00dea68823c05186,
                    0x00d788d203f5b462, 0x00b2fa663ae543fc, 0x00043aa5d912ebea, 0x00cb5986f161534b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0018e6ead6639948, 0x004dda12eae6de03, 0x00caa941d947e621, 0x00c0d660b90d13ff,
                    0x00c0695ff3632fb6, 0x00cac4b144a3cfd3, 0x00ec0855e4a6aad7, 0x0022e4dd68b5cbc9,
                ]),
            },
            // 8·256^52·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f542bf638a774e, 0x007c55ee27451ad8, 0x00995f2ead97690d, 0x00a9c1773e69b2b2,
                    0x00723631470ad9fd, 0x00ab2276175ff4d2, 0x0088a2d6f786a8f7, 0x009372ede3065a9c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b8a391af206c56, 0x007790addc91922d, 0x000bcbe74ec55a3f, 0x00b6841ebcf9e5b5,
                    0x002380a8acd2cf06, 0x00b5471fc6d3f39f, 0x008ce30174f46872, 0x00e5916b068c638f,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c33a058eea4aaf, 0x00c8e9d4298b6d2e, 0x000da6bfd2555f4c, 0x00b148dfcbb22645,
                    0x00f63182171ac9f0, 0x00be04a47b7c8ed4, 0x0032eece0a3a58a5, 0x00beaf683123c916,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^53·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00edf817cea12733, 0x00d2561271bbfca1, 0x0027e233870178f4, 0x0042a35414a1b315,
                    0x003eaef45c87cea4, 0x0034a0b3ee8b150b, 0x0090d9d1479e2e59, 0x00eacb7ae9d6c630,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0034c3a96dcfd029, 0x00c6c73a22a96f18, 0x0097c8f669763ed7, 0x00c23904749c8d72,
                    0x007fca29a23b08cc, 0x00b86481a4abaf35, 0x008b9f915311f0c0, 0x00ab016f96a250f3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00f52518a9322743, 0x007eb107b670ae4c, 0x006062779c1b5760, 0x00f2e30e705c0d78,
                    0x00c70a5020343313, 0x007532ecd73107cb, 0x00144cbc775bd55b, 0x0051d5ca9e42cb24,
                ]),
            },
            // 2·256^53·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002ded582014885c, 0x001a13c1f380c03f, 0x00026a8f23021bbe, 0x001c5c91bd83b101,
                    0x00dc22b03bb183e6, 0x00fdd484939ae99f, 0x007a57a8406f4e10, 0x005a857748b57b3d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00b6972eedd6f796, 0x00446d64d551c901, 0x00e94b1677a8c641, 0x00fdd3a5f90bde26,
                    0x00ba0ac31a86ef8f, 0x004da6fbe0beaa37, 0x000f2017334e72e0, 0x00217803704adb2c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0049c9d789c82822, 0x004a0b1d11699ae2, 0x005962e521a0e96c, 0x00139f6dfc21dd8e,
                    0x0013b653303e46b5, 0x0052d72cc6b4526e, 0x003019b069884c38, 0x00afcfe7c9c8fa9d,
                ]),
            },
            // 3·256^53·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00687d27131b5cfc, 0x009b3ff0ac6e42c9, 0x00c5cbbcc2fc2ee6, 0x003766326814e52d,
                    0x001c6bba9292d652, 0x001a172d5d134bd1, 0x0035cdab84c1a5ea, 0x008f7a4dde4e5367,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00fc88af8643732f, 0x008e37ab75dd011a, 0x0058cc81ca1d5472, 0x00bc26a3b807b99a,
                    0x00d9c25c0f7f301d, 0x00bf719d552a25e4, 0x00471af2541f4e38, 0x00f584969a74ca84,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x0007032856a5531b, 0x009323305e6383f6, 0x000990b697589db4, 0x0018f20b7d52a897,
                    0x0043bbefa61b5cf4, 0x008f671447d473bc, 0x00bfdc45e93be7a3, 0x00e69164894d25a0,
                ]),
            },
            // 4·256^53·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00c0f88ebf241a82, 0x006f5b8e8738e7e9, 0x003e7ef34fb9a480, 0x0074c1c79ab09cb4,
                    0x00fb99290baa3587, 0x0092dbcfac178857, 0x0052cf87ccae6f47, 0x00de459c3d530af0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e92e7d9760c420, 0x0061599dd674d72b, 0x00538e1e3613bba2, 0x005e554dc7be5750,
                    0x000e8d1bd783f449, 0x00b88c11c700a471, 0x00ea7ae81e956917, 0x006200147cf88a56,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00049b5c8574535a, 0x00c874ee1e1d27e5, 0x0034805f8b425cd5, 0x0095359daf815806,
                    0x0075ba39edb28ca8, 0x0005ae367d0eaa87, 0x009c8761fc13eae9, 0x00f798991472493f,
                ]),
            },
            // 5·256^53·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00a021adb4d4adeb, 0x00d21e41de0b394f, 0x0036ccd840316df1, 0x00f0188a5a5063da,
                    0x0076b65af6b10527, 0x008faa8b05bf7765, 0x00ccaf5b01936adc, 0x006adf47fb1e289c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00e32c5332867612, 0x005f28351c25e1fb, 0x005161e5f68a5e63, 0x001edd9cbf1c1672,
                    0x00e26620d073b33b, 0x00b3afbfc1c07c7e, 0x003a2af8ecf024cd, 0x008d67de4c0654d4,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a8de0432c43fd4, 0x00816cc17b23f436, 0x00ecd17c6031495f, 0x00d5423d05b6a4ef,
                    0x00b70f911193af33, 0x0098dc41ca1c5e70, 0x00b998bee94bc51d, 0x0079d97609c824a1,
                ]),
            },
            // 6·256^53·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002f009e25717d9c, 0x002c5c91ff411cc1, 0x00cd704b5eb8c30d, 0x007909c83e2f0685,
                    0x00a4e455ef23fb67, 0x008c8a3db91fb9fb, 0x00b0d591d9be043b, 0x002f1fd1743228b0,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0030e5ff7bffe1fd, 0x00f8c8a92ca80a33, 0x0037300ef1869151, 0x002c3c6850ed48fe,
                    0x00ccbed283a85018, 0x0041481a8a08bbd7, 0x008dca34650a7fd8, 0x0045d94a5973d332,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002c6fa8cc6ea070, 0x0047f42ef5c42cf3, 0x00ccc09a34cd445a, 0x0088e70ded286ead,
                    0x007eab1ab0337e03, 0x00d9ac5949f8cf8b, 0x00082c7636e95c60, 0x00014b2a56d82aee,
                ]),
            },
            // 7·256^53·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f06ceaf9b3833c, 0x00e4c70be500682f, 0x0046863cdc48246a, 0x00e7aebb0bc598de,
                    0x006d696fde6b4ac6, 0x0020f95cdd73f8f8, 0x009effb4ecf16623, 0x003fd8a780de3e46,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c2de453911bd0c, 0x00ef6c1482ca299c, 0x007dc628bf91b21e, 0x00a792981d1b1930,
                    0x00b380818c881809, 0x00d7d4b4f4e2f3b5, 0x006d01d609a4c34b, 0x00c10222c5668c47,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002d4dfc85240b59, 0x00d79ea58b7a1c27, 0x00a4e5860ad26229, 0x0080a1f37f1307e2,
                    0x0078d0290ead335b, 0x00eaad627f656e61, 0x00aafbea240ba3fe, 0x004e222e09a02ff0,
                ]),
            },
            // 8·256^53·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x007ee7e007f5a8a0, 0x006e3b967ee69c5c, 0x005948a82ef893b9, 0x006ad82a12365177,
                    0x0077d12349236a54, 0x0044228a7247f5d2, 0x00bf0ca74f12a07a, 0x00e84164e75a533c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00ea8b5d7ed1f1fb, 0x002ba5870d0aa61e, 0x0050cd63cde363d9, 0x00b104ac4e9734bc,
                    0x00cf072bcac6f741, 0x00b4338988f3da48, 0x00fa65dcdcbcac49, 0x00f7f00e24e93a19,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00ca65c11a5da63d, 0x00afcd1889cec72b, 0x008f7b46408114aa, 0x007692d057991f3d,
                    0x0043790fed90c984, 0x008257bc403d495b, 0x00899b984a6299f0, 0x00d0e42c6eb8647e,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^54·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0028f644f1aba3c8, 0x006ac266f5a1dfc9, 0x0093d742d65eaabe, 0x004b33d58f4e3eb7,
                    0x00e87ff708dffe65, 0x006d3678eb98a103, 0x004520b394c25a05, 0x00eb0054e6d91280,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00c8dd3739fa9f95, 0x00a62792888ee883, 0x00cf490d46415c8e, 0x0084d0e14f6a9ebc,
                    0x00258ce0107d515f, 0x00ba07a5c58f5dbf, 0x008aec152912585d, 0x00ecef7633806721,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00edc80286780d72, 0x00b68e74e37342f6, 0x00cba9211f80f428, 0x00c5eced6aef75da,
                    0x008811f30bd9d9c7, 0x006d65b20bc8dd1c, 0x0053f5b950965a34, 0x00fe4704b4d460db,
                ]),
            },
            // 2·256^54·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00577f79c3ef8031, 0x00a5d320cd9f5da6, 0x007b8a999d300ee8, 0x0020ce0e8ff067ce,
                    0x009465eccd57c41f, 0x001d8e6a615d9acd, 0x00de0d7f6dc0c1ea, 0x00b531f8c0c7368a,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007f37d4ab3e364b, 0x00c032dd64469eda, 0x0083688ead9e03d5, 0x00c6d4d40ef148d9,
                    0x0017e769ef7dbba9, 0x003968da1ccd3179, 0x0069a014487b0850, 0x0052d829e9be056c,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00371337666b3e2c, 0x007285fd56ae9e46, 0x006921826629dd7e, 0x0073ee95e50a5e0e,
                    0x004367b4ec7fc165, 0x00f49325c9b9e87b, 0x001039a1d86608e0, 0x00a7c0a56218526e,
                ]),
            },
            // 3·256^54·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b4c0415d4e10b6, 0x00e35fe5edc620fd, 0x00d8c3d7fe16924a, 0x00ee77e00f3dbf22,
                    0x00940a14ab50ae76, 0x00b77c9bd87175f0, 0x009a445619373691, 0x006bf511cb071c0d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0037da9f79776e0c, 0x008f3986e3e846e8, 0x0054e8e06c9e6d58, 0x00c55c8e95f85bc5,
                    0x00d46edca6f2d191, 0x00e36f98d52f408d, 0x00227dcf4a8d053b, 0x0038995f6391b1ba,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x001664032397f62c, 0x006bc3e58ede160a, 0x00beabbbe3ecae39, 0x00b813d04374da7e,
                    0x001b1c797dcd4811, 0x005d63e0ee911b4f, 0x000cb7fbc6fbc9c6, 0x004ec79c57e2a127,
                ]),
            },
            // 4·256^54·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x0013e3aa4751dd3c, 0x00772a1b11dcf853, 0x007c0cd30be72b3a, 0x00bbcd020b61738e,
                    0x00917ad03005bf6c, 0x00ed46d3d4ad182a, 0x006f2cd7176ac8f8, 0x00644b9e3c98161c,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x001185507a54add7, 0x00e220e22902a41b, 0x001e2b5dbedd2b4d, 0x0086f05e14c74d28,
                    0x00fe5f789f3dc274, 0x008246a084e6dd2a, 0x006e688b0c24edb1, 0x008762f2a5a08135,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00400851f0ebfd35, 0x00ff7f3601bde083, 0x00dad95e990ee4f2, 0x00e7c9dd53ca8168,
                    0x00fd6af72ce431d0, 0x0035f30623123251, 0x00b63c944ab8662c, 0x00e1617d007620c4,
                ]),
            },
            // 5·256^54·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x002aa9b7935f9674, 0x00166799f636f1d1, 0x0005075fa34476df, 0x002f47bc792be742,
                    0x003c4a0c4a77bab8, 0x00a7773746f2ec39, 0x00b00efec2b632f5, 0x008b994e9eba9a21,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f828aa5b4aad5c, 0x00789ed41f8fede9, 0x003f5b065bff5891, 0x005f4c5c15242696,
                    0x0044f9f763c16332, 0x00c591838e9b995c, 0x00ede83f5a79222d, 0x00dd787999458689,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00a34e1293065ffd, 0x00fd53cba7d55dd5, 0x00d18483b5142f89, 0x00f372c4c04b3b4f,
                    0x00afe38196fe43f6, 0x00ee8233f96d8cca, 0x00edca0dac5a87a8, 0x00782b045dfa4128,
                ]),
            },
            // 6·256^54·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00e062fb8bf7e074, 0x004f312ec16e5165, 0x00c76d7ae5c6afc1, 0x0025c0582db43e46,
                    0x00c85d2745e20431, 0x00ba54b214d8e66a, 0x00526410cee8c0e6, 0x00ea81cc1af36e22,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00162946b98af2a3, 0x00eeed16db379dce, 0x00900b497c6393b1, 0x00addfa5250c7ffe,
                    0x007a216c315f40f0, 0x003e116a67516607, 0x00000bee47d44fbf, 0x00e01483183f1dd7,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00030bb0c688f64c, 0x0090665b0ec5cf34, 0x00d86db2547dbc65, 0x00c68c12bfad113f,
                    0x008ee5612c620686, 0x00dd95a4baadb4bb, 0x002c0dfe54743e80, 0x00c142117b571c5b,
                ]),
            },
            // 7·256^54·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006a1790a3a1a061, 0x00642fd24b95a57f, 0x0079a43514c7b483, 0x00e71c5cea9b0164,
                    0x00cb7103c442af96, 0x007a9abb1e0dc537, 0x00d2e3e9bce2b072, 0x00aa4932f27bbdb5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0094db1f9a874c98, 0x0014af9d2c4ee236, 0x007747a07c722894, 0x00aefd6f43721805,
                    0x005798cac2e793c3, 0x00d5c65cac0a1c22, 0x00edc8a814900248, 0x004050f14f9f55ae,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b7d76a2e5f02e1, 0x0066f9510eaba725, 0x006752c4672900df, 0x00c4068c16f7add7,
                    0x00985ef7fc441770, 0x001f42ff0f3c70a3, 0x00ef04c4eb98c021, 0x000df6a4f8006b84,
                ]),
            },
            // 8·256^54·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x008c0030287115f8, 0x0027d27ca1604e6c, 0x003ffb4a393823f5, 0x005b7213385fa229,
                    0x00a6b8ec2bc845f9, 0x00bd6cce88e4b5dd, 0x00b949b92606ea1b, 0x008caeec83387804,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00f492293a30bdc3, 0x00dd341498f90a60, 0x00ce424043e0e813, 0x00a23656f7d670ac,
                    0x008366197503f5cb, 0x00014c6eb5b0c59d, 0x002fe4ab5db2f070, 0x00fea07ac5f6036b,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009973b65ba6b9de, 0x0075506e35b82859, 0x006b8b3f816c37bb, 0x008bf833fb17adbe,
                    0x0071c6a77628f357, 0x00306df0de6ec597, 0x004266c38faa9daa, 0x00f142c5e1b689b5,
                ]),
            },
        ]),
        LookupTable([
            // 1·256^55·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00efeb39cfe68490, 0x00828623ce46d1bc, 0x0021efe8616c332b, 0x00c4f81361ad9331,
                    0x0093069fbfad6725, 0x0001b68179e51b6c, 0x001cd885f5d80f88, 0x00d09aa76c46d5fa,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007d8e7be0f9c92c, 0x007b8911d9550f23, 0x00b93b6f663bbacf, 0x00fac63b73bde439,
                    0x004891a801b44d58, 0x00fcd43545091863, 0x003f809bc5d7e9ff, 0x00cf25fa4e587b95,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x009902a3bae8dbdc, 0x00d1e631daa4065c, 0x007bfa6884e674d4, 0x00ba7eec429b5a5f,
                    0x0045f439a6a0ba6a, 0x0070afaad958f604, 0x005213f162d27bed, 0x00aa2449a40ff2ff,
                ]),
            },
            // 2·256^55·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00f4764d37de6030, 0x0043d65a00df7e3f, 0x00c1e21884d5a158, 0x00d820084c65c7b3,
                    0x001b57c5b9606caf, 0x00ed2c10f38ff44d, 0x0032a747476ed885, 0x0013c85c64b1a00b,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005ba102baf9d389, 0x00e5f45b77949940, 0x00225eb3ac7e6484, 0x00767d4d2cf75544,
                    0x004bd13fb8c9a9c5, 0x0059cc20dfe29b65, 0x00d727a89056ee61, 0x00ec00b7250e9113,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00d23f812bd06249, 0x009fa64b7b29001f, 0x000f4f39fda9a929, 0x00670e68426c0b0c,
                    0x00d2ee01637e7eed, 0x000b6c6d63afd6b6, 0x00b2183e160ed1ad, 0x0073d91962a3dc9c,
                ]),
            },
            // 3·256^55·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x000fefb71619a4dc, 0x008bd2ec84054f5b, 0x004fa2d898b96703, 0x00e2b4ca6f4bad17,
                    0x003730f105afae80, 0x00ad6aa4a8f1ea6b, 0x00954f1cbe0b7236, 0x008ecc92367490f5,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0071af2159707b7b, 0x00ce4c1fe0e632cd, 0x00d828eddf8c5dd2, 0x00c58cb5580a3465,
                    0x0080b751d4a979b4, 0x005495704ec22b29, 0x00e6d9edbc8692f1, 0x0022efd989df3692,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x002928a992f104ce, 0x0093c005eb00dd5a, 0x005fe1e77416bffe, 0x00b0a22a5f82e51e,
                    0x00e90778db53e67c, 0x0028ec5931fd7737, 0x00610a99308c93d8, 0x00b7ee065cde3723,
                ]),
            },
            // 4·256^55·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006f3d893c732625, 0x00f0028605f2a78b, 0x00e147d740f4707b, 0x00165f1e4eccc739,
                    0x009df8a2be2a8880, 0x00afd838b6e20bb9, 0x006e5303ba2433f6, 0x00617c4cf81dfe78,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0013ce5417044b02, 0x0000d229e28c0636, 0x00b26540c7140495, 0x00f28091f74ad411,
                    0x009074b073a7ae5b, 0x0082d6282922699b, 0x003bb077ee21d372, 0x00044093d3e898a3,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bcdd08f11ca98d, 0x00aef21c0f80098b, 0x0025114b251f0443, 0x00d7594ed275a747,
                    0x000674e1a5662974, 0x00187a24d2416964, 0x00ffcad85c5dda7b, 0x00931e8f25613e0d,
                ]),
            },
            // 5·256^55·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00911d51d4d62842, 0x0032ec42271dc0d4, 0x00afb4a8edbcbb9a, 0x00433a42e85d9b9c,
                    0x00ee882662e0aea7, 0x0092ae65958328c6, 0x00f312c79b3ed82b, 0x00997d672a81c824,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x005d8333ef154d36, 0x00b2457eee18cc47, 0x00caab3f399c0331, 0x00471ad7d295a05b,
                    0x00cfea613bf4862d, 0x0066733758b6cbfd, 0x00b9a79520174552, 0x0079079bfdf66d84,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00963150b7b572f6, 0x0067d35b9ea903cc, 0x00a1faa1026da716, 0x002c9cf7de26db9a,
                    0x004a78918894e11f, 0x001701975b8d061b, 0x00f960757eeb7c48, 0x0079fa72d2d3375b,
                ]),
            },
            // 6·256^55·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00ba1f6e340bf86a, 0x001f1ee431af01fe, 0x00adfb71482abd84, 0x00723e66c2695266,
                    0x009b35b615832f5c, 0x00d27d943e82bd40, 0x001cae440aa98b6f, 0x00df264a6e1d5bc3,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x007858417ba9ee9a, 0x00af8c651ea6d470, 0x00fc2c73ad77801e, 0x0064642070edf252,
                    0x009de4eeda052588, 0x00ad8bcd1df7db4d, 0x00b6d84d1296fbb3, 0x00b68d6782f80e99,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00c53fcaec3453c1, 0x00341af9ac36fd3a, 0x00e2ea6e946dffb7, 0x005cb3e0aa7f74f2,
                    0x00063a2882079ad7, 0x00b07cfb560eca49, 0x007b271e1e70c84c, 0x00ec3e6e260dcc34,
                ]),
            },
            // 7·256^55·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x006995670d30d8ef, 0x007428c00dd5f05c, 0x00963e642d41f247, 0x00b7aeae65e7406b,
                    0x00fc8ef7ad697c10, 0x001bfed14d2c8ad3, 0x00694d6dadeb4456, 0x00835ffd1c48848d,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x0066ed84944e9b2b, 0x00614f6f83d01369, 0x0095c5094114852a, 0x00723b3b614864ee,
                    0x0062cae7e5f0de7b, 0x00f2e92aae175de0, 0x00ad9f45d81934fe, 0x00ca4eb5eb1ada98,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00b77028650ecefe, 0x006b79b80a5e375b, 0x009cc6421122b6fc, 0x0089e0779a89ab21,
                    0x00205af8bf81df95, 0x00161991b65db3c1, 0x007090b9834e92c8, 0x008049c707555867,
                ]),
            },
            // 8·256^55·B
            AffineNielsPoint {
                y_plus_x: FieldElement56::from_limbs([
                    0x00b6cb341e400f1d, 0x00fdecd7b88d37e4, 0x004b1c85bb436eec, 0x0087fbbc07bc365c,
                    0x001b426f80054cf6, 0x005c5e4830baa280, 0x00da91aae19054f7, 0x00d18b501f142fc2,
                ]),
                y_minus_x: FieldElement56::from_limbs([
                    0x00702d1e18caaa34, 0x006a21b952693a26, 0x0012895638edea2f, 0x009033f4d6a57b2d,
                    0x0008bb24086df889, 0x00758da0dcdf8d2a, 0x00da790498e6e0b7, 0x007817f6233600ed,
                ]),
                xy2d: FieldElement56::from_limbs([
                    0x00bf500c1c584602, 0x001d6c6c7f82e1ee, 0x00d7963eb1d54adc, 0x00a6459719343c62,
                    0x00f702fea362fe7d, 0x004a6441d105a1d8, 0x0014bc4f8f610c4c, 0x00801e1cfe3cffe5,
                ]),
            },
        ]),
    ]));

/// The odd multiples B, 3B, 5B, …, 127B of the generator: entry j is
/// (2j + 1)·B.
#[rustfmt::skip]
pub(crate) static AFFINE_ODD_MULTIPLES_OF_BASEPOINT: NafLookupTable8<AffineNielsPoint> =
    NafLookupTable8([
        // 1·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x006079b4dfdd4a65, 0x000c1e3ab470a1c8, 0x0044d73f48e5199b, 0x00d0452714141818,
                0x004c74c393d5242b, 0x0024080526437050, 0x00d48d06c13078ca, 0x000508de14f04286,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x006079b4dfdd4a64, 0x000c1e3ab470a1c8, 0x0044d73f48e5199b, 0x00d0452714141818,
                0x004c74c393d5242d, 0x0024080526437050, 0x00d48d06c13078ca, 0x000508de14f04286,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00df1c4564ea331a, 0x0061d62834161d17, 0x003ecf13b4796719, 0x00da5ff1da720e7c,
                0x00c217b6d342cfe6, 0x00ae3e60d92d1368, 0x00eaafcdf0965bf0, 0x0055ffa716590db7,
            ]),
        },
        // 3·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0018762033a8e9d1, 0x00c32a67c92a4508, 0x0099302174f92415, 0x00e207a4f0b28b59,
                0x007f4ad2d98d366a, 0x0051a7aa3d395073, 0x00ac47968b2b0d73, 0x00d5cf9c39aa5d3c,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x009d41f91a5d116b, 0x00042c25ad3e30c5, 0x00e9850767ccea45, 0x00b432b740b50eda,
                0x0019bbfcaaffdd49, 0x00008d8f2b798bca, 0x00a812d3e9adc233, 0x00a4ff2dad6287aa,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x000b42f0ea3bafb0, 0x0059870898d3885e, 0x00597fcbdfc20a72, 0x003841e868634cb5,
                0x00086bb2c6e94f67, 0x003dcaeacd0ef7a7, 0x0088d22e4bda8eaf, 0x003d0f765fc58d64,
            ]),
        },
        // 5·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x007df075e2c965e5, 0x0012934b40a4ba1a, 0x00e893030d9580a2, 0x00cef5813de24da5,
                0x00e75c1659252dd4, 0x00382c7ed245c7da, 0x00c528c2b26437d4, 0x009f6f3645321672,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0019db89bd7ef409, 0x005ff48a0008e158, 0x005d3f2cf040322a, 0x002fb4241189fce4,
                0x00faab198facad97, 0x006f504e50f9e512, 0x002848e5a6883032, 0x003843e2cd9f1ba2,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x006002863953cca9, 0x005afcbd57993475, 0x00a5d022985ece8e, 0x00f3589f2890ff24,
                0x007ffb2336bae939, 0x004c3f255a2bcc41, 0x00e3072f6f52f12a, 0x0082887cdd778188,
            ]),
        },
        // 7·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x007ebf3afd88eef7, 0x00565ce679233928, 0x00376d806a48b5cb, 0x00464b4935106c60,
                0x0067d353d479d460, 0x00c88543d541d088, 0x006422dab61ce371, 0x0082d57dadac808f,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00d59b2183c14092, 0x0012ef26b6293f7d, 0x00099737423927b9, 0x003f7ab668e1089a,
                0x0097831937f8459f, 0x00aecf35323073e6, 0x00de2b6edf68125c, 0x00e94a2e7444a083,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x008ac16bda0a22cb, 0x00328b5b8baca129, 0x00c4430cae21f220, 0x009825793d3719d7,
                0x009f552a31229c6c, 0x002e8edb13a85eda, 0x0071ec6f91f43916, 0x00118fa4f210c971,
            ]),
        },
        // 9·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00338e746237dd85, 0x0047dfe71b12255b, 0x005df53a3afd12e5, 0x00ee2f5c3c29a24c,
                0x005067ef2b0a1918, 0x00cd8255ae290d7a, 0x005d3113b49041d6, 0x00ac088612aab811,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00defd5f838d37cc, 0x000ba70aaef1f7d5, 0x00591ab68a196deb, 0x009cefbcbc3cffd8,
                0x008f80af12757bda, 0x003686170baa3c2c, 0x002cb8f68ac81878, 0x0090f657622c572f,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x009638a507a2bc83, 0x00cd3b1d4611feea, 0x0008720467eec542, 0x00c3acf70796d9d8,
                0x007dd7552c98f164, 0x00d615ff2cbd6cc8, 0x006627a88e17b86e, 0x001029ff967973b1,
            ]),
        },
        // 11·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00e1fe5b0c9bcb76, 0x00b46fdd6c6fdd2a, 0x0066e8384b1bc2c0, 0x00cd94b963311e8c,
                0x0039d57b25448cc3, 0x00612af7aa01fc80, 0x003866c55fd2258a, 0x00a30f113ecf17a4,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x002e49719cd1b6e0, 0x00ecf16bda00de7b, 0x007be97138157ae6, 0x00532e91c098f8db,
                0x00bbb0c9258792ee, 0x008b4ffd7f461533, 0x00db08e2b6960577, 0x00632ad15bee090d,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x000d06bf8c577b8f, 0x00386a2d94922143, 0x002ad8e3f1a00f07, 0x002b8f1f9ec646bf,
                0x00f8ffed740b8446, 0x009bb167f1ae94a5, 0x0058b5c2dbd04add, 0x00d3a97d1da90c49,
            ]),
        },
        // 13·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00eddc1f312e8473, 0x0085b135e0fa749f, 0x0008d6ffd0868d6a, 0x00d443f8d51a7343,
                0x00591784a83fe5b3, 0x00da9c54eee64e65, 0x0034736d29987e5e, 0x000b81545480991f,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00819c2280bbe5b1, 0x009c7e6f6527af6d, 0x0048202e5c358db6, 0x0071b7fe97f0287a,
                0x0074f6813aadd6ce, 0x007c1ed41bfdf35e, 0x000389c9a6c8b7c2, 0x009cec0ed624ec47,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0064c22034430a91, 0x008395d2c8484ef7, 0x000d3b414efba4d1, 0x00781613f1d907d5,
                0x00ac204ff1d05754, 0x0054990b333b9ccf, 0x00d58626573e7fc3, 0x00f73619e38d2ba5,
            ]),
        },
        // 15·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00509af914476923, 0x0011c33550d164ff, 0x000b30da87cf19d3, 0x00e50025e0c0da50,
                0x002fbdafc2049368, 0x00bda81096475f36, 0x0073615280ac88e4, 0x005b20ad99dd63e9,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00860f252aa25e1b, 0x008d40130c2eb1c0, 0x007dc5085500e6f0, 0x0069993a2531c9f4,
                0x002e89d69a6367dd, 0x005f59d92cca19a1, 0x00591236626ec35d, 0x00d0c9ada4dce115,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00b72366affceabc, 0x004354a8962a6b39, 0x005e92634032aae9, 0x00ed0c249fc235df,
                0x00a3d5a78f73defc, 0x0055ebf8b01f182b, 0x00ce4f7c28fdc3d9, 0x0078c383c2aef70d,
            ]),
        },
        // 17·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0001db379360e671, 0x00f9d58ee8ba4ca5, 0x00153aabebe598d3, 0x002d9ce5be60358b,
                0x00ea6465cf2e9b10, 0x00e2e518f5ce728f, 0x0020a0ec04ae0ef0, 0x0097039fb1076365,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x003a7f953064419e, 0x009a2359790a7b89, 0x002eb20813a4fe3b, 0x00a42ecd30105004,
                0x00f4024a36507191, 0x00ba52f41b36a38d, 0x00aed925808b0415, 0x00a6978f88d92067,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00a02355bd46e7b5, 0x00750af1d912c068, 0x00e414ca6bf4dae2, 0x00a2a5a63cb50f9f,
                0x005758391cd19463, 0x0061c647b6982702, 0x00e3ab2d6fab5c4b, 0x00d5c8b012f969c1,
            ]),
        },
        // 19·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0082a279acd57d19, 0x000273c02231289b, 0x00c9577970101776, 0x00676104048e6284,
                0x008c53de4bb44808, 0x00e15d86621b36ff, 0x00a16444e8e5b19b, 0x00ed915245a83f68,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x002415901f361a42, 0x00f01efee680248d, 0x000da6f0936aafad, 0x00057a9662f6ea5d,
                0x0064c8c732748576, 0x0040e08454e76253, 0x0068359540701966, 0x00a83229bacd4364,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0020eb99e4d6f63e, 0x0076d764262e0866, 0x00d29235a4c5b4f3, 0x003de9e91a5a7099,
                0x001324ee0ecde13b, 0x002b0872d6d62203, 0x005e7f0ced93fdde, 0x0048c078804d2231,
            ]),
        },
        // 21·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x002ccdc49ed2728f, 0x00ee286224d3a8bf, 0x0021ff583a190a39, 0x00cdd0186e6c692e,
                0x00e3e95a0218c161, 0x002b90e8108e1fef, 0x00ca3abd38eecd48, 0x000271033ae22dbc,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x003baf662632a4f8, 0x003cf59291b0e753, 0x00f4a968ddf2ce74, 0x00cddf71ab605fcd,
                0x00ea963a72515d5c, 0x00084c558e54ded6, 0x00f36fa934dd604c, 0x00624d4ea6a80204,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0072696238ae4a76, 0x00de611dbe43e8dc, 0x00ca9d338f42c331, 0x0001aae26aec9cc7,
                0x00ea384f728d7849, 0x00ba7139c9d3c252, 0x0043457fa39b09b9, 0x005f5ce7ca293665,
            ]),
        },
        // 23·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00e5746d48354289, 0x0041845b28ddc31f, 0x00155d1df3429f33, 0x00dde9af3633766d,
                0x001ceb9c7a4f63fa, 0x004cbb540765344f, 0x00b39906d09d628b, 0x003c3db01985dae9,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00222cafbff699bb, 0x0082016f98aa7a0d, 0x00893a0ebd88cf99, 0x00e0c420178c9ce0,
                0x00879f0def7a43cf, 0x00e803b896f2fbd4, 0x00a4495f65ec5ccb, 0x00a3dbc7f6b4857c,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x007db2a7a332f311, 0x00727da2eb448251, 0x000e38b2c7f6c6cb, 0x00945be400294f0f,
                0x00ebb383a1668646, 0x00edeb285031b615, 0x00998123e939320d, 0x00d143114c17ff3e,
            ]),
        },
        // 25·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00f8968f94f8e7ce, 0x00a72c442072e696, 0x0016c9bbe1c8bafc, 0x007f5ab5e50bcd85,
                0x001d8e238b634351, 0x009ecc660246ff31, 0x0022fdc7e2caa24d, 0x0082a5e66fdfdbb1,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00658eec4065f5d0, 0x00c810e465c17842, 0x00eece6896dd1b0b, 0x0077e6d36ed85545,
                0x00143e8d8dc2ae19, 0x0026d19b2f006d3f, 0x00e6b3473a0f2860, 0x0006c8ca25242868,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x000f8fdb9260bb54, 0x0014ccc9e4e6e038, 0x00edcf0f2bc40162, 0x00ba0b73d9a48e7d,
                0x0029ebe2f90caf0c, 0x008ffa5a2cdf532a, 0x00927345b1d701c1, 0x0044897412858332,
            ]),
        },
        // 27·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00e12eb1c23c730b, 0x002d3dfb7ac9f5a7, 0x00d11136fadb59ac, 0x006b9bab1d510413,
                0x0079b48eb0dafe93, 0x0079bbb9650f2111, 0x002db4e030fd2a96, 0x002aadd45d25559a,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00643cecfe04c59e, 0x005cafaeed95ed1c, 0x007e5929029e086e, 0x00867232d59ac45f,
                0x003b6999ce3c4ee1, 0x003bdabbb74dddc4, 0x00f0c11562aa991a, 0x000cffc156ec6cb6,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0019562d7a3ff12f, 0x0067132e59beea7f, 0x00d51da3c8dbfb81, 0x009fcfdf298b13e9,
                0x005715d3700bd9e7, 0x004b811b1250e94a, 0x0047271d31a89898, 0x00eeb2269957ed38,
            ]),
        },
        // 29·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x003d8b3b67b2b21c, 0x003d3c7e387e305a, 0x008b5387d8595628, 0x0010330ae55d6ce6,
                0x00ee76e80d17a2ce, 0x0024a6bd5472a868, 0x0089b753c7776e94, 0x005f749a78e97a1c,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00d85508cf1c9676, 0x00f4329559a30d1e, 0x00da044b5e848ec2, 0x00b414de5278c971,
                0x0020c558b8d4f431, 0x0061eaeeb515dde8, 0x00055955aed6f5e0, 0x0082171fac74af3e,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00857e11fccd2459, 0x00663171f7693d18, 0x00aeb28c00954298, 0x00ec02b0d6857e39,
                0x008e99e3b225fcce, 0x0057966d2e96615b, 0x00fd6f0e4193a571, 0x003ea956f7a9bf0a,
            ]),
        },
        // 31·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0085cc4d170c2ea2, 0x0011ba08d2a0182c, 0x006a36af867147fa, 0x0098892fb0b9fed7,
                0x005e27ad6af86949, 0x0006ca5d5e60220a, 0x0098688529992751, 0x00c1e9a05021c4e1,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00b73f9291ee704d, 0x00f5166e8ddb1dd3, 0x0026596cb55f7d65, 0x0086dfe7fcf24b70,
                0x0006fb5da6a7a5fe, 0x00d8cc37c0ccf9e9, 0x00b7d71da5d20409, 0x00aefbad3cac92ce,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00512a86c79aa317, 0x005a2e22497996f7, 0x00cbe8d495b55c01, 0x003634b6552dca00,
                0x0087fc49f046650b, 0x00cd32db15c3e586, 0x008a61e64c82d3f2, 0x0081f25a0f9ed4af,
            ]),
        },
        // 33·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00ae77f5cbc01088, 0x007e8b2ecdf6bea5, 0x00c369eb4a6279bd, 0x008725a98772aa28,
                0x001a6aa3620eea46, 0x0001331081dcbae2, 0x00dbcdc6808916f6, 0x004a354a090ebadc,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x006d4ab8d02bb286, 0x00191a3bdf327b66, 0x005c1c3d1fee631f, 0x00b10749725b6014,
                0x005ebcf035c6720d, 0x0034e55b646b80da, 0x00e5cb3ce6dd3954, 0x003496b1c6063229,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0077e68684f58685, 0x005b814f0c85718a, 0x000771262eb50629, 0x00c34695bcae0778,
                0x00d47d5176e3ac65, 0x007c1bf343e33185, 0x008dbb1cf82c6bf7, 0x00e2a47fba4babca,
            ]),
        },
        // 35·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00539d8aa4e7ee1a, 0x00e089dc4eb8c680, 0x0081ec6f52602bc4, 0x0067176f1b6b55d2,
                0x002923654c26428e, 0x00424bad9fcd7bc6, 0x00bef58ac3750cd3, 0x003abd5d47f7559e,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00c67ec7f93ba80d, 0x00ce27ff01c09486, 0x00c18dd2e1e5ac43, 0x004af9afe1be3122,
                0x00e480d4aa0ca178, 0x0060c8521dfb8d09, 0x003d560289a2f22d, 0x009a2bf0c7852756,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x000a9d2c6bc77c62, 0x001c87e63c50e57c, 0x00a0b6393c673082, 0x00df58a17b03fb31,
                0x009b8f0a5d5d7612, 0x009fea3360c33237, 0x002133d020fa990a, 0x004e7c4986d494c3,
            ]),
        },
        // 37·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0095d155fe710cc7, 0x00bd30746bbb438f, 0x00f562061b1c6fe8, 0x00c91281eba065fc,
                0x00d46df3de616664, 0x0037cde072b18eae, 0x000c4639d7522801, 0x0017a1ef7047cf55,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x000e168883de588d, 0x00df4b6050034212, 0x007e17187dcc95bf, 0x0014cfc1668a5d31,
                0x00322d63e5f4f4ea, 0x00af034f1fed9b86, 0x000d059cafcb9233, 0x00982213ba421b47,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x009f103d7deb48b5, 0x009d7d4f1cf8de59, 0x0021b524139e4d40, 0x00bc565c98eeb709,
                0x00e3ac0638782b5e, 0x00b3d24fde2efae0, 0x00129dd184712dfb, 0x00c7676803c8355b,
            ]),
        },
        // 39·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00bb3506a7fb65b6, 0x00ab9840918d31e0, 0x00ed895912cae430, 0x00a4a069ae7f5d65,
                0x0086aeedf7b478fa, 0x00e1d4a624647978, 0x00f420ba89a0d3f6, 0x00db791adb8f0d54,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00409fde4d0c82e1, 0x000324d38bbdc1f0, 0x007f68e27d92f2cd, 0x004c6734de69bef1,
                0x003e4dcc98ec3b85, 0x00dffc75e62796c0, 0x00c2f6e0271ec037, 0x00e2dc399b3dbcbd,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x002f9fe339a729d8, 0x00fdef7021244b0e, 0x00cc9072e1bfea91, 0x00bbe6d5ad0e84c9,
                0x00cc2ef0a47f99c5, 0x00274cd819276495, 0x00fa6ce229b6ff0d, 0x00eca5afbb9c4dbb,
            ]),
        },
        // 41·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x004cfdcf9f3f33d6, 0x00ae2764ebe5fed1, 0x00e3aa6d5082a27a, 0x000476b36048e25d,
                0x00388d73a1a719d9, 0x009b62b2b545afa9, 0x0006eb66847b35f1, 0x0015616a2db2f1ef,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00b259daf7425086, 0x005d538eee3d0dcf, 0x008cc72d266a9ef7, 0x004c51b76d50188e,
                0x0074160a0e6e52a7, 0x00842227568b81b2, 0x00ca8be106c556f4, 0x00519c10f69adb2d,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00851b9678a2161f, 0x00b0ac0fd449769c, 0x006e6d7e2c06d0f4, 0x0088fcad189fc78e,
                0x0079a00505090c0c, 0x0087490f87723272, 0x009ff809c212b40c, 0x0049931347a97230,
            ]),
        },
        // 43·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x009e9ec0d34cb1cc, 0x00a794a50b286d4d, 0x00c97329afc7c22e, 0x00968d37340fea68,
                0x009f6d1e733d3a8f, 0x00e1b971b5838dcf, 0x00e556cfea71674b, 0x00aaa89e2f1572eb,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0050ef1a1c853ef4, 0x00980560b220b4d1, 0x002cca76c13b47fe, 0x00aa20f7a3425a4e,
                0x0068e11f34ee3957, 0x0076c76cc4067ed3, 0x00e5e644481ce42b, 0x003288b6b38d2444,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00336f44d0baa718, 0x00c5e312f6f80031, 0x0075b5919c91b5c7, 0x001124edab8a1818,
                0x002e5f940f5ace2e, 0x009634e5ea80d3ca, 0x009dc85e266a8b67, 0x00f0bf0ca26c5e2c,
            ]),
        },
        // 45·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0058f6ee85a3bfb3, 0x005957d630c47802, 0x000abebc7c08888c, 0x00d841e769dea974,
                0x008c00283d8d66bf, 0x006a9e86fe346547, 0x007588c4946a41f2, 0x008907ee69520d23,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0093975870a13c22, 0x002a468a0ba859be, 0x00f29f616b081e38, 0x0092c86e68808b4a,
                0x00636db289c9f360, 0x00640e631583ebb0, 0x00019081b4feb8bb, 0x00a4de6e74b91028,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00a74e6fa845231a, 0x00eff943b0eb0c4a, 0x0086c066db5b6099, 0x00e71c7b22b14371,
                0x00d39c76831d098d, 0x00ba2d2fd942dd5a, 0x00f17ad46bd9c27a, 0x00f10bbf856b5fd5,
            ]),
        },
        // 47·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00b6ced21ffa83b2, 0x00a529e51bea2df2, 0x0050f24e4825f972, 0x001316c534da391b,
                0x00f57a7900a10cb4, 0x009afcb61470f38b, 0x002a6470421e6847, 0x006af958203d3e84,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0086c2f5c4c0eed9, 0x00641b87d2d245af, 0x00434f00448ce0d5, 0x0094ca0b4a480489,
                0x00448d6c5b232f06, 0x002872205af55366, 0x00d15e2273cc8458, 0x009111a36a5e560b,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00122f68a8889f6e, 0x00eb248f92fc8837, 0x004c4014d02a2a5b, 0x001348450c03a4a9,
                0x003806c0ab37a6e8, 0x00eac66c4073966c, 0x007aeb691ae9c656, 0x002fea2b586933d1,
            ]),
        },
        // 49·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00aa9d004105a858, 0x004ab541b9cf98d9, 0x00c8ef72c0e7e28d, 0x0005dfc99d686b28,
                0x005245797404d08b, 0x00efe33a356ea305, 0x0085764e6f08dcb2, 0x0009afdd8f23ba67,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x002a654fffc838b4, 0x00d63db9c6b1ad7e, 0x00bb7598f6cf14f7, 0x0014f6e1e7908347,
                0x00e32477e4fa7e99, 0x00164e27db1ef0e7, 0x0055ecfc5208f204, 0x00893294e1672edb,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0088b11a3503ad00, 0x00615212e411c9f0, 0x00424c0a6a1b8afd, 0x0050e2f9a50e2246,
                0x00f61078201fb2f2, 0x008b40ad9c0c7fbf, 0x004bac0969bad482, 0x003b57811749c46d,
            ]),
        },
        // 51·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x001dbd1135b4fe0d, 0x002c23d23bc5c26b, 0x00fb7348b148e372, 0x00ac6909c06e21a3,
                0x0063990324bc60e1, 0x00c592f675f0000a, 0x00f4e67dd451dbd6, 0x00d048afc3d77911,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x008910e331af4ff4, 0x00489f31f68af095, 0x008b223c2b42ba02, 0x003a647a6e9812cc,
                0x002cf8722a32cac4, 0x00726e757a5e78cf, 0x001a58ac28624846, 0x00839e442a8859c6,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00d41bebfd36deb3, 0x0041a9fe8c081b24, 0x0094f9db6df264a1, 0x00a3bf10ab7186ae,
                0x00ce748c10dfa0b2, 0x0091f615badbfcb3, 0x003c07451e369c7a, 0x0050e39326611aec,
            ]),
        },
        // 53·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00d9bdb083c550c5, 0x00331ac15e156df6, 0x0031e13b7013cea0, 0x009cd58cec02c4c6,
                0x00d5f9a2c412d397, 0x00592f09946922fb, 0x00a9e000f2f2dbce, 0x00b3f56b8b2e4408,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0061b765a2ecdd90, 0x00b0d815a270aabc, 0x00a3469f3d238ef8, 0x00c68115a1d12029,
                0x00ac246360bedeb6, 0x001357ead3ebfb15, 0x005d8cf4221e3886, 0x0063a34f21271baf,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0097a1fdc4871507, 0x006ae3cc561f077a, 0x00b250faf9ce9001, 0x00f66c636c8b87e0,
                0x004031d2efef092a, 0x0023c4e0cb84f625, 0x00ed2d8302e2cbc1, 0x0018817cf88b7474,
            ]),
        },
        // 55·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00ac2e639559e59e, 0x005be18ec13c038b, 0x0060c2e441163c56, 0x006827fc9f656d0c,
                0x0004da6c12054443, 0x007f1a0adccfcfef, 0x00ca04b602ebd312, 0x006d35ba22f0cbd6,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0041e64c64f96d09, 0x0038fa1ece4d01ff, 0x00183903ff6225a2, 0x00f1f002ce9dbb91,
                0x00d24daba918553c, 0x00b7adb2a98dfd35, 0x0098d64969c66e06, 0x00a0bd6b81220b98,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0055f12b5d85f422, 0x001f12578627d6a5, 0x00b638f29b5a0a16, 0x007f1d890c99d828,
                0x005f020b1a1721ca, 0x00d7c87c30732f77, 0x0053ac21f3e7cc2b, 0x00f59b1dd85d11a7,
            ]),
        },
        // 57·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00256dfdef5d6394, 0x002824ed03296d4e, 0x00fe1a6a3e475727, 0x00fd1429835fee37,
                0x00d83802e18a2578, 0x002c487d405565ca, 0x00f76d0cb6607e7c, 0x002b9cd65362b3e8,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x009365f562702547, 0x0008db6659ac0862, 0x0002eff4af191ad9, 0x0008fa1c55a978a2,
                0x0062b17471a3cb11, 0x00d48bb55af3c7e7, 0x00132f72795710f6, 0x0088fd485f447b86,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0032c39a05cd0210, 0x00c406ba743a106d, 0x00baa3ed36bc343b, 0x00979969d46ddb9a,
                0x00d37cd4f5dde4d0, 0x00c7e9bb3bd1ab4e, 0x00c506f06125946a, 0x00eb4635e586a812,
            ]),
        },
        // 59·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00eee8c7c611959e, 0x0091597272a0265a, 0x00d7bb7e99491659, 0x004d5af940f2b415,
                0x00f3347b34e2a0c8, 0x001ac179f3a9bf99, 0x00bccb4e7486f40c, 0x0033aa6d51b6ad90,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0088246ca2c5d19f, 0x00024507f6687115, 0x007cca87757e73c4, 0x00dd5ad6750092f0,
                0x003380629d1664e0, 0x00d31c151a8ef49f, 0x00a5d72d624f4d0f, 0x00db1afbf0eae377,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00325afbaab1a26a, 0x004f9ad50647ff4e, 0x00473e34825b83ce, 0x008d69677ce9f8b8,
                0x004188f457deb79c, 0x00542fc91e870c56, 0x00efc4d92c685cbf, 0x00100238a61e7353,
            ]),
        },
        // 61·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0088a8b7c94a8008, 0x0033c23ec06afcd9, 0x003e726da32a2b4d, 0x00ef27bf086834dc,
                0x00a20c310ce2fff4, 0x00d3614cc1651f0a, 0x0089d4d0b125bc1b, 0x0004afa543fb53b2,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0055a958ad37e1e3, 0x004cf5b92164ee81, 0x0090aa26d34aea35, 0x00624a4b094660d4,
                0x0009c2bbeee1cdf9, 0x00af77438e96b00b, 0x00501de4475e2025, 0x001390b9d7087469,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00fd160364959151, 0x00d9e7616b94266e, 0x00e2c0fa7c6d4ae0, 0x00736ff570532343,
                0x00462eee0cb0818b, 0x00331cb5fba68df2, 0x006fb87cc95990bf, 0x0075598e900275ad,
            ]),
        },
        // 63·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x004a7db804774d36, 0x008d5f507bbbc5d1, 0x0087ec71660f629d, 0x00946af4c88280c5,
                0x00c9b29b16b05b92, 0x002e7395ee2d2b6f, 0x0024863655c51bc2, 0x0076d7930d0520f8,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x001d4d482eeb017f, 0x00bf432a7c7e06f1, 0x00bfc81358e9ac28, 0x008a464fe8efc08e,
                0x0048030a0ff6c0e7, 0x00f6dce32a395591, 0x00256855714d9d22, 0x0001d94cee52956e,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x001535277c3f33ac, 0x00f3f4c4f98d3391, 0x00619f6269750990, 0x003896ef04928335,
                0x00be9567b3889e80, 0x003eb2dcd8353c79, 0x0032f381be46e62d, 0x00a03d2a7523370e,
            ]),
        },
        // 65·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00ca9860680552c3, 0x0076b5ef7bf58d74, 0x00286320c15820fa, 0x00ee74980c749107,
                0x0067b5b93121b5b8, 0x00580f57ca386d96, 0x00644e5998e63b54, 0x002a2e6d1941a467,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00c8278d148b0d4f, 0x007d888c806cf3f9, 0x00e5096c0967686c, 0x00fdf024a031a487,
                0x00ad6150d9e31e3b, 0x00cbd769856a0be9, 0x008221d73e81ccac, 0x002ebb2a163e593f,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0055f8c84c80478b, 0x00402a292d588ab9, 0x007a09b1d9ef8955, 0x00edac49cffcc84f,
                0x007732da8f6983f6, 0x0076a34e83cae4eb, 0x0007365ff47e8a71, 0x00cd87c1e5408155,
            ]),
        },
        // 67·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0056f05d22d004b1, 0x004bc297847f5e00, 0x00a5d8af74108ec4, 0x002782ee17b1541b,
                0x008c6cc378939b65, 0x009858b12fe994af, 0x00790f8097dffa86, 0x00ce2a3446504f4d,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00feeb8fa0939d7b, 0x002fccba97a2399f, 0x003de44976d3cb06, 0x002c837161e23b55,
                0x0035729fffcef4c8, 0x00fc348bd83ed684, 0x00730faa25e9158e, 0x00f4f3b64d83e4fb,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00073b1890839455, 0x0071e5674f07d714, 0x00e5d15aad15bb15, 0x00e16bd16d4abe1f,
                0x00c1a0740a84bf86, 0x00d4a2e276c0cdd0, 0x0045dd60f9815dd0, 0x0069d67661345bb3,
            ]),
        },
        // 69·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x005f6ab08987a58d, 0x00620436cdf3171f, 0x007507835bdd7f7f, 0x0062fe74647b4b19,
                0x0061ef02aa0a5b0e, 0x004c7861170fae4e, 0x00a694e59ac3bb2e, 0x0021ca90b4e07d3d,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00644deacad69ef6, 0x00a23ad182bfa953, 0x004388529f81802e, 0x00bf3e42380350ce,
                0x0087376d647fd941, 0x00c088aebf553858, 0x009a032b4ad40401, 0x001dd29b7cd53a19,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x000f89b2cd3db8d2, 0x004d35e1af4df272, 0x00d796b09ea77f68, 0x002e6e18700ceec9,
                0x009c57cb988d2433, 0x00314097e97b725b, 0x009adb65cad456a0, 0x008c981a794a53bd,
            ]),
        },
        // 71·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00a65fbfea309b40, 0x003beca5cbddeaed, 0x007a2afd7fc26c82, 0x000d4b89cb9a99e8,
                0x001268549077638c, 0x0030d03b9e24325b, 0x00e7f553aad30b7d, 0x007fdec744def9a3,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00f91c4240017515, 0x008227ad24e8870a, 0x00b850671cbb0250, 0x00c1f81125292506,
                0x005643eadcddbca7, 0x00025ed0282cb2f1, 0x00fa2df13b201f48, 0x00901084345c802e,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0028e2a0873a9109, 0x0056a41f479008a6, 0x00a596bf48662399, 0x004a5088f0d4f145,
                0x0065d4d7dbb1186c, 0x00a0b51a3f00641e, 0x00ba5c174ea5e8ed, 0x00afeb8a4b00609f,
            ]),
        },
        // 73·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x004bac9e66c3ac9e, 0x0065ec8eb48c4007, 0x0097b981a2153b08, 0x00fdf87dad93c1f3,
                0x00dd54f7a71bf42c, 0x00fd0d1b2205dfe4, 0x005d06c41b8862ab, 0x005e38b4d49df988,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0065e09beb24ab42, 0x00fc5591cb31371f, 0x00cfb9bb416434f9, 0x005a8448b00ae445,
                0x006ba55e6f3c633e, 0x0028ddd7e3ab5c82, 0x008faaa702c3c3f7, 0x0042d88e45cfbdb5,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00711d29a2f0276a, 0x006800574ef762a9, 0x005bd63ee01b6b7b, 0x0071c2cd5b419121,
                0x0024648e6419572e, 0x006ca8a48a060dae, 0x000eea0dcb37e4d8, 0x004ed03bef45c443,
            ]),
        },
        // 75·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00141905bb83f76c, 0x001a6a06c92ae2f0, 0x007e27079fcdb1d1, 0x005f668f296bad4b,
                0x00e77aa9237e1719, 0x00bc54fe8a37035e, 0x005a4788d5abaf25, 0x001215eca9165ccd,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00c5735978067f50, 0x00d5b0e5e590596a, 0x0048dfa5d9b45253, 0x004a2ff6ee863cbd,
                0x00142649db693125, 0x00538bd9d9fe53c9, 0x007afff2ce03f86d, 0x00e2a7432405debb,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x000f9eace19d57c1, 0x0093075acff55b06, 0x007b51ce9c9b6a75, 0x00fe6dc5bd03d59d,
                0x004a55fab26c274f, 0x00a277bdb6406f84, 0x009809958bc31f30, 0x0074ff1c18796c51,
            ]),
        },
        // 77·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0087cd14750a301c, 0x004a617c8455e8fe, 0x005b52d15802cb16, 0x00daf1d61ea6061e,
                0x00211c0930f74e24, 0x00069cdf3a36a8fe, 0x00c9ec93365b7a02, 0x00e4f51e94109327,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x008f79d9b736dad0, 0x00cf9182d74998b4, 0x0074a2e4b3fda223, 0x002d551e1bec88eb,
                0x0065491edec776cd, 0x005e5d4dd19078e2, 0x00f3f3b3bae395f5, 0x00db910d16134599,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x008fcdd4bf5429c0, 0x009a8ad7526b0af0, 0x006353c77dcd528f, 0x00bd85f5936ba8f9,
                0x00bbd5ebbe242026, 0x004bd2350efcb5d9, 0x007c7a997a5e5c0d, 0x008be0c03057a89e,
            ]),
        },
        // 79·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00a29380a0c6e724, 0x007dffdc3d6a6c6c, 0x00bed30516da9348, 0x0007a3857c9b8639,
                0x00581f883f64b7ec, 0x002db5f148eee078, 0x00305e8487b6cc61, 0x0018b33359372743,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0029cad2c4e24ef0, 0x00eb37d6e28977f1, 0x00ef8c3fce1c5d95, 0x00c322408e960213,
                0x005d0b452705d903, 0x00e9bdd9b2c7ab54, 0x002f0a1d599e54af, 0x00c3a695f1bd30f6,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00bdaf03d2940acb, 0x008e51fb1f64523a, 0x00bfac4bf4173d1c, 0x0097a10a815a03a9,
                0x002dd8e8e1cb23ca, 0x00b82d0f186d382e, 0x00202b392f52da66, 0x003baf6dc0a30f0b,
            ]),
        },
        // 81·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00bcc446b8d573ed, 0x00e7c17d2d716819, 0x007326636a197458, 0x002e8e51f9a24b6a,
                0x0005cf93e3f8678b, 0x0068998f8bd723f7, 0x00bdd64c07c78880, 0x0062c1e114fdee0a,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00892636b8b6a082, 0x0038081343e2bc1c, 0x000f40d94e38c79b, 0x00a404c52e476dc4,
                0x00508086a15ae438, 0x0090185359c7efc2, 0x00dcbad6a24ec3ed, 0x0033c8d0aba583d7,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x000b6c8541e3e296, 0x006aded67d4b287f, 0x00d709c17e9765a2, 0x0089a4cfb3b22c70,
                0x004ade7880454d67, 0x00e8686757e20178, 0x005e2c71fafe420a, 0x003eb89a81b7b67c,
            ]),
        },
        // 83·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x005621128dc296ed, 0x00e5290baa83e876, 0x0072af616eff8afb, 0x002166a0fa862de2,
                0x003c499cf6d2bf05, 0x002333cc5dc721a2, 0x0068fdfd65c1b351, 0x00674da7f29b7e4b,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x007d2b60fe01d98c, 0x005518b283730b5b, 0x00ba1f8fc2b1dfed, 0x00361536bf00f51f,
                0x0063776082807e27, 0x001fdb6315802441, 0x000f95fa19a96c71, 0x009294bcb4b7d066,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00589cd62e0bcef0, 0x002b97fee2c0d3a6, 0x003bbaf94e7f52d9, 0x00f044aa76f91d47,
                0x00e1ecaf22fb8947, 0x0031e1527625d91a, 0x007e717d4ac7ea01, 0x00f760b91ca0c18e,
            ]),
        },
        // 85·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x009af798006b7346, 0x0049e3701e1cd262, 0x00dc8e857655542d, 0x00ebc7d90891cda0,
                0x002db79a89833ca3, 0x00294d9a5f74cf13, 0x0001b66cb7fe7d0b, 0x00350769bb5bcadc,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x002abd8f7a5197dd, 0x001a610d58dc55ba, 0x000795a8ef631e87, 0x009a25cb3b983b02,
                0x00861177b6b9a395, 0x00b4951ea8f23945, 0x007157165c7a067e, 0x00439a31e0b39fcc,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00e5173bdc7e7404, 0x008589d142102023, 0x0091eea2d0869caa, 0x00498c5bb1d6f266,
                0x00f98b86ec4a0bf0, 0x00bcd0d2b7a227c6, 0x0018042a5dd2bd3e, 0x00b71d42babc1b9a,
            ]),
        },
        // 87·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00ab26b3d5e1e39b, 0x00d00472b0b9afd9, 0x00aec7c6f912886a, 0x00387b35f0c78915,
                0x005c58022ff6199f, 0x00384b83238b52a6, 0x004b48a1358a66a2, 0x00cebd6db7532c70,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00745f102c7b1289, 0x00e398b2a5700448, 0x007d601aa5316ddc, 0x0081a64de3c38773,
                0x008484aa8e9d1a7d, 0x00120a3030e1f082, 0x00f0882cbed5ba47, 0x004d2d0729accbce,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00cda8d5a265dc89, 0x00fb70a8c7f7b109, 0x006487f8ffb36fd2, 0x0038e689abaf1ca1,
                0x00d1dbfa4377d18a, 0x005d89f2d3c9ef28, 0x0039b8d245c94fcf, 0x005d6fd012e4bfb0,
            ]),
        },
        // 89·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00f5da86eb6757a9, 0x00baa4d814e0a024, 0x00211621b5e6d6ac, 0x00df3dcc94bc8240,
                0x0097487e0653b5b1, 0x00f238f89f13c68e, 0x007731d9771725e0, 0x005ac4868f5b9bd8,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0074e3c7096719fe, 0x0090001722dd0134, 0x006cf874684cbd63, 0x00c3cf506be99f30,
                0x004484a5764630b5, 0x00a0a5764055d2b1, 0x00c1fae517a34c21, 0x00e1b5c4a2a8122c,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00b7a3ac5eca4dcd, 0x002e889d2dfc5542, 0x00fb0eafcaddce12, 0x00ba66beefc80e4f,
                0x00830fe518dc9ab9, 0x00da9d5b61de147b, 0x00b0955ef746ec14, 0x000942da14bbd243,
            ]),
        },
        // 91·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00f1051f5d2a2c2c, 0x00fe7635459b0d30, 0x001f9c5ebe0df7a3, 0x0064fcad16fbb774,
                0x00455857ee976b2a, 0x00ef70b5ca3c5ffa, 0x00382adf8bf27ddb, 0x0072da560ea05f8e,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0033e0b6e3aeae71, 0x00fe34675495e4c4, 0x001389b40f6d0505, 0x001210297f935c11,
                0x0064c5c8a4dab88a, 0x00515a72e957daa0, 0x008e6d17866c6e1e, 0x0063ed57b4864977,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00898407c7603ade, 0x002cc498f2cbeb0e, 0x001e6f895489c97f, 0x0034c0cc87fc156e,
                0x00c6737e3ffb106d, 0x00267c6d29ea39e5, 0x00bf16d718294655, 0x00b1db98f89cac82,
            ]),
        },
        // 93·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00b19cf1c9425282, 0x00c7f295f9c0f576, 0x00d1b20d14c4b17a, 0x00e06e6e792f125b,
                0x007c7dfdc14f935d, 0x00ae5d5a65798a1b, 0x0004254bab4ee77b, 0x003b086586d3bc51,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x002dc1fdb1956719, 0x007bab2e5f381b43, 0x002d0616e159f4b2, 0x00b9e01b0a40b965,
                0x00ed2ed090ad7c87, 0x00b76fac21255be3, 0x00eaccf8874e5dad, 0x0091198121e43733,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00871bf2597d1521, 0x00fd4cd833cafc1a, 0x002dbe1441477a0d, 0x00450db738d0a691,
                0x006c6b4e7c17392f, 0x00a3d87f08d22058, 0x006453d1c070bde1, 0x00f903255f13d218,
            ]),
        },
        // 95·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x004b6dd7fee569ee, 0x00f24e13f4637c95, 0x009cacf799b4e0fb, 0x00319361ff12fe54,
                0x00e0ea0fcfbcf44b, 0x0088870a9061d902, 0x009158c12e791211, 0x00012812a88d63c8,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0057a35dc8b12492, 0x0015a9a97b9fa907, 0x00a4ae1104d6c434, 0x00eb476202fe620b,
                0x003b4d0dcd24b04e, 0x002d1ba885759496, 0x00953bfc8ba0d7df, 0x00849eab060265f2,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x006fe8d25c3b90ff, 0x0067a3edf7111f8b, 0x0094a959e8e23c6e, 0x00fd6ed35a5c74ff,
                0x0036bcd013a933b9, 0x0053642b8273e1ff, 0x0005f07cc0d8bc69, 0x00af7da3daf9b809,
            ]),
        },
        // 97·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00321599d2487d2d, 0x00be7b0c4263f2cc, 0x006d0c991300866f, 0x00da059f37eb32bb,
                0x00ed8ef391198596, 0x007e3f5ebe31c7e9, 0x009a25a6fa0db598, 0x00f8daf71a6bb23e,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0029f637aff0e2b6, 0x0031912703392de7, 0x00251e19bc8f522b, 0x000142c1d3d0e012,
                0x000e37e7353ae6ff, 0x000d7f7de2ded47f, 0x00f9c1015ebc932d, 0x00ea4c7062043877,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0066f8bff8f667f9, 0x00ccc3a97c1d52a6, 0x00e277872ea65cb9, 0x00bf8ce2f3b9e2d7,
                0x00496f47505b8424, 0x008ea6ad40bf4ac7, 0x00f9aba615e06539, 0x00c63c7d01006a1e,
            ]),
        },
        // 99·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00ee5b2e8f7743ee, 0x005930a8c016d3fe, 0x008b82c85b9b9fa5, 0x00d09f65f91a7868,
                0x0034b375ef034160, 0x008ccb1633e8d024, 0x00da81ef17c27ab5, 0x004fe8ffa81be1db,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x004861e967294bfb, 0x005929ba68eaefd8, 0x0044e0b1e470b886, 0x00071bc916710d7b,
                0x00706dd72124b8ab, 0x00ff4d5fb1c13ac7, 0x00a40e2ba84015f1, 0x0057d8b1802388a3,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0057a3ed5a20a2c0, 0x00fe92cf6e5dc5be, 0x00566be37a92ab49, 0x00b794b5df0ed45d,
                0x001ff996d93dc175, 0x0081428e1a452791, 0x008b3a05c5fa68be, 0x00ad87f271009724,
            ]),
        },
        // 101·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00d872bec9e085a0, 0x003bbb117f75c0dc, 0x00b8cfe4847c9e0c, 0x0007557b307ce2b3,
                0x0039ac85b2db1a4d, 0x0083957a011ecee3, 0x0091403605fcb2b7, 0x001c6f02c1d6f726,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00318faebddf37f4, 0x00ccac36ed4a6197, 0x00de3b4e0c62919c, 0x00802e67f2d3855e,
                0x002b8033959fbda5, 0x00b4f29a7178eed9, 0x00ea8e0b26daaa4e, 0x00381be0194e4090,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00e4ec25edd9d2b7, 0x003b8dfd82182d89, 0x00102b968ee0b9b0, 0x007cff2059434eff,
                0x00ce81cc0803a19c, 0x004ead2830778a2c, 0x00d511e60b366a71, 0x009ddbba57186842,
            ]),
        },
        // 103·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00faa21a1cd2b1e3, 0x00095f21a82f8dd9, 0x00710c2f09d2acec, 0x00a5ac9c31169fae,
                0x00228b5e8940daa7, 0x0018351e091e4f7e, 0x0010ed789e09ce3f, 0x00e1dbe249b04be2,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00df752d88fb0357, 0x00b99a11aea5f57b, 0x002ec5bbd28d1f79, 0x0007a7e484d9705a,
                0x00a1cdff09eb6d86, 0x00ecd5fa308728e3, 0x006b64768dd46188, 0x00a8b3f74b2c37cf,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00a9aeeda540f855, 0x000b54038ff509d9, 0x006eeeeb63519046, 0x00f83ad00305a118,
                0x0022c47e7e7a9a57, 0x007ea436e871e572, 0x002bfce1f9fd901e, 0x0038a543aa4ced85,
            ]),
        },
        // 105·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x008379c467932ed1, 0x005c9b8672f5082d, 0x006ed0fa1912442b, 0x001008074e26f005,
                0x00458abaa8ee7d2a, 0x000fa59dd280ffe1, 0x00dbb88468c64339, 0x000ed0ddf5d7072a,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x003b5d2367c8a3bc, 0x00d8fa458b570520, 0x00e18828e3afa352, 0x00a8f331421e0aaa,
                0x00816cc2bd8eb9c1, 0x00985eeebda5b721, 0x002aaa231347ad97, 0x001989d8ab7525a9,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x004d3738efb61733, 0x006b652a076eded9, 0x00aca466ef367f63, 0x002f3e047480e014,
                0x00dd5bdde246701e, 0x0010ebeb72772b2a, 0x00a0832de1ce64b6, 0x0068e3d2538334ce,
            ]),
        },
        // 107·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00aaeb5da643c25f, 0x0098f88e8c417dad, 0x00616aa576c6a37a, 0x0097ff5c732b862f,
                0x0047e8fe7076a49f, 0x0004ae3651e08e69, 0x0080d9b8611f4a64, 0x0018f09d525c8368,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0040814d9d968e6f, 0x00c9013b1b843ca8, 0x00ac01b166fbe395, 0x00e822009229fd58,
                0x003ccc80a4585310, 0x008406f4633e0907, 0x001d0618a911a83f, 0x0061c4579228d7b9,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00cbf09540cf33ad, 0x00c6a719df0904e4, 0x0059a58b4f0c727f, 0x0033330a9f6ab7bd,
                0x009322b5e1dad4d9, 0x0004ba918f66b51b, 0x004365d02a99a019, 0x0087e3060c4ac2bb,
            ]),
        },
        // 109·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x005d14ed87dbb156, 0x007b785dbd81ad15, 0x0079b0bb5436cb24, 0x00e5d8fe908334b4,
                0x004e0841e44ebcf9, 0x0031681c9fd638fc, 0x00ad0418e7cd5213, 0x00b165c44976ea28,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0066e8ea8b382f76, 0x00669cc06a8812e8, 0x0047ad376afc93af, 0x005b5a5aaa0741e7,
                0x008c4d4dcedd8a95, 0x000a312a17db3108, 0x00dff56891ba687d, 0x0098bca8bd911915,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00c193acb648bc82, 0x00abfc9064921794, 0x0073a763885c635d, 0x00cd44e947b54883,
                0x003221294f7bbc86, 0x00e07f9c69172269, 0x001c0a94b4dd0ebe, 0x009a17bc0ea30b49,
            ]),
        },
        // 111·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00c7997f1babcc6b, 0x00d220c44c89fb84, 0x005cf789dd0cc68c, 0x00716bcbdd3e6a93,
                0x004d3ee92aaf9650, 0x007a4f9dda33a204, 0x001f91b9a30cc534, 0x00cdb3b908521800,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x0048b04cad2216f8, 0x00e6026e5b0481c6, 0x006a01282c585651, 0x0045b44d983a752d,
                0x0065c791ba9546ad, 0x00b890f847d574b3, 0x008a9f8bb37a5fe6, 0x00dd7725dc3c62e4,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0041ab830a24d70b, 0x00e506a8b340be59, 0x0023bb48a9c5c358, 0x00a39adfacd154f5,
                0x00bbad974e1b845a, 0x00f12b033e52e4f0, 0x00b84b37ffba0a62, 0x003ed14a115ceeb3,
            ]),
        },
        // 113·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00175897db238a95, 0x00b4faadd78e20b4, 0x009e0eb7bfb44583, 0x005546adb27d28d1,
                0x0089bc42eb0d8d14, 0x001e6ef61b27b5b0, 0x0031c39bfde1f506, 0x0051357f75760904,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00d804ed60acbcdd, 0x00fe553f87e3a30c, 0x00a0ea184d0088a6, 0x0044dd89e6d9c5be,
                0x006fd95682886581, 0x001c0e7c56718eeb, 0x007408f6aba23bf1, 0x00c288d07a30ae60,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x0055e0a12d723706, 0x00c77445707b8894, 0x0022158e17dac1d9, 0x00661ec60feac66f,
                0x0095edb2408efe09, 0x0040892e87dfca6c, 0x00f1ca76bef62581, 0x001fead60ae205a4,
            ]),
        },
        // 115·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00859386f0f0cf5f, 0x00e476bb447417b3, 0x00527f60aea07079, 0x00ea50971b79dbf8,
                0x00953dc26dd6a36a, 0x002ce1d264b2299a, 0x00944e000ff96829, 0x00e434adffb5b243,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00f111493a3ab2e8, 0x004fa699fb57e86f, 0x00c22b9c4cdc73b8, 0x00eca1094a4720d8,
                0x0044a61686694243, 0x004771da49b1b201, 0x0061b642963c52eb, 0x009844952997518c,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00c88047cb26e61a, 0x00c3ac85ca4a9d39, 0x0072868644616e95, 0x00875a3c426069cc,
                0x0058a1b899f74d9e, 0x0057dbf27a2c6749, 0x00fdfcdf755e4fe9, 0x0076b34a9723ac8a,
            ]),
        },
        // 117·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00cc72e2411854a5, 0x007a97d6a18eeaae, 0x00de4706e736302f, 0x00e8ed640aa160f3,
                0x00f98b00e48c0960, 0x007abd5f499fda29, 0x00f25ce909788e36, 0x00766449f99f073a,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00e07a172161c063, 0x00fc9452342070ae, 0x00062dbf08d3afb3, 0x00222bd116cd215d,
                0x0049a3852c919868, 0x00e18e862d88a0ad, 0x006fe9900539e2b1, 0x00ba61d6f1009360,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00d4d4d622b057e4, 0x00482ea7f2dd7cf4, 0x002fd7e82e47605a, 0x00b8e533b23ab2f8,
                0x0097d5d1f506996e, 0x00c08f9a18b38451, 0x00ceff4b56a5bfb1, 0x00505eb28c179e65,
            ]),
        },
        // 119·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0021f08d71c8945b, 0x001fd78da2ec0081, 0x00330ab3ceccd190, 0x003fb628e03fda08,
                0x00474f7f25d4566d, 0x0088bb8ec378075d, 0x003175e4983255b4, 0x0076292bcd54429f,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x008234b08f3644a9, 0x00cf5ee0a9867c32, 0x008a4f91bf281195, 0x008dbd4820deb840,
                0x00d742d48d4d39b6, 0x00d9ec781d3bfc76, 0x00e9c8fc1a696a76, 0x00aced3a3bad13ab,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00a32754b596d232, 0x00ef905e77d3cdfc, 0x000cedf1a38646cb, 0x006f4ce7a2e1b836,
                0x003775923ba0668f, 0x00bd42d1bc8dc176, 0x0054d65bcdf4c7d3, 0x00cec30784ab9bf8,
            ]),
        },
        // 121·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x0062ac38f656a658, 0x0092bda479755f66, 0x003d235e256f1b39, 0x004081a00dcec8fb,
                0x003dc3abcff87355, 0x00300307473191e2, 0x006fb055e2899297, 0x0033ee392b375c76,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x004de4bd4f5ab084, 0x00149143f8463843, 0x003bdd5ad1cd1a00, 0x009daad1cf32cfa6,
                0x000d07d515421e2b, 0x00088e856f36a086, 0x00734d461349f1fa, 0x0059f25c377fc4b5,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00bcaa5f2e059e05, 0x00ccafcc1dc05264, 0x00d0debabb523e06, 0x00c9ea0425bf08b9,
                0x0010b3de015df1b1, 0x00d2d5cdf54f7e66, 0x004808f4e43487e5, 0x0021765772c5dbbc,
            ]),
        },
        // 123·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00037ec8bec88a51, 0x00cb140703d6f9ba, 0x0029d6aa1667a6e1, 0x00028254906a02f4,
                0x008e99a1d11ae165, 0x00cdae0842a60273, 0x002a9b872d7e0f8f, 0x00a587da4aa0955e,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x007dee065e32d9a1, 0x0040f8b0f5034d68, 0x000f3cb7f7f1c83f, 0x005939ec863021a7,
                0x00fc3c05a9b53212, 0x0060abbfb554be41, 0x006efa2b2dace780, 0x002cd5aa3f84559c,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00afb8458cfb40d7, 0x00276d5247845ae7, 0x001bdaf36de9280a, 0x0047b267fccaa210,
                0x00360cd9a28c223c, 0x00e06b7097ab1a03, 0x0013c93112ae26a2, 0x00d5d7aab04cdff5,
            ]),
        },
        // 125·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x005c07863ff76a3b, 0x00a333464665854b, 0x00e86d291cf44683, 0x00c42ee731f25cf7,
                0x00214446a492015a, 0x00cf16398045914c, 0x00197e4476872784, 0x0083072a0d241cda,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00462cc2341381cd, 0x000f6bfab5f70037, 0x00367ec2f8950c9a, 0x007f76b7c21dd9cd,
                0x0087e633bb7f26f7, 0x00c7b3e5a33d55a3, 0x001f7f6fc0acca62, 0x0017d4e59d8e76d7,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x00bc12712532a46f, 0x007a53ecae7668c8, 0x00de4ade57f93ee5, 0x007e693eb4800c1d,
                0x00deb4d1fe1f7488, 0x0086987d37fdec24, 0x00c81cbad23da434, 0x00f035cef02a89f3,
            ]),
        },
        // 127·B
        AffineNielsPoint {
            y_plus_x: FieldElement56::from_limbs([
                0x00e44777b2d98a64, 0x00efbe4955fc4f13, 0x00f604345826150c, 0x0018862b32323686,
                0x00279b19e7755e68, 0x00eed9834a261ccf, 0x0030f41fba7dfd86, 0x0056e8dfcb879b12,
            ]),
            y_minus_x: FieldElement56::from_limbs([
                0x00c800e22ec9332a, 0x00f4849486c2c67b, 0x007f7a5f338bf42b, 0x0042162df98f5a17,
                0x009c59891e5080d4, 0x00c7c2cd5f5cfb7a, 0x009028112fba44c2, 0x008cb0fbd1df1471,
            ]),
            xy2d: FieldElement56::from_limbs([
                0x007d87ea2e682176, 0x00d23f22a360ad15, 0x00a04a96345e8358, 0x0010ca11105a3545,
                0x007cd8535f45cdd3, 0x00e23b93a79c2c73, 0x00e3a3e19bde467e, 0x00a54fb55a00c0bb,
            ]),
        },
    ]);
