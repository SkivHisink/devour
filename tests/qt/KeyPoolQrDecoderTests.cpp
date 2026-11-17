#include "app/KeyPoolQrDecoder.h"
#include "tests/fixtures/PoolWireGuardQrFixtures.h"

#include <QByteArray>
#include <QPainter>
#include <QTransform>

#include <algorithm>
#include <cstdlib>
#include <iostream>

namespace {

void expect(bool condition, const char* message)
{
    if (!condition) {
        std::cerr << "FAIL " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

struct Fixture {
    int version;
    int level;
    int mask;
    const char* text;
    const char* bitmap;
};

// Independent fixtures generated offline by the existing vendored rsc.io/qr
// encoder; the production decoder does not share any encoding implementation.
const Fixture fixtures[] = {
    {1, 0, 0,
        "c3M6Ly9maXh0dXJlMQ==",
        "/lv8E5Butrt0pduirsEFB/qv4BsA7/Yn7rZQgvZAgJP6xIBE9/uucFg4ut2V082ur/MF8a/u0YA="
    },
    {2, 1, 1,
        "c3M6Ly9maXh0dXJlMg==",
        "/vm/wRNQbrLrt0NF26Xy7BTJB/qq/gB3AKMOEvDbOeTkT2+0ijxy2linR79IO+JIN1PP5v2AQ0f/pGowRJGro9/F0Ubi6j83BDeo/ue0gA=="
    },
    {3, 2, 2,
        "c3M6Ly9maXh0dXJlMw==",
        "/vkD/BK7UG6MCLt0G5XbrXeuwUXlB/qqr+ABfQB/BoGIySlrWMKECQqJPt+xl4Foa8/DT9SV0qYhIF9nLfZqbARuv5vxabUBC+Mq/IBkvFv652qw"
        "V28TuvuPrdZbA6678q0FWsbv4rHwAA=="
    },
    {4, 3, 3,
        "c3M6Ly9maXh0dXJlNA==",
        "/mJtP8EHGJBuiAxrt0+Alduv+vrsE+WpB/qqqv4BsOkAM//R6FTANlry/hB79T6yAOQnnkg273E+Ks+bjXESGJ6mW/R2IQBzAsiS0Saff5f6kwu1"
        "rBps5vNkOG7OByLRG9BYio8k/ABAu8a/vsUrEEyhMUuiX6+F10V2uuts9MEEtsb1/l3OSAA="
    },
    {5, 0, 4,
        "c3M6Ly9maXh0dXJlNQ==",
        "/oawa/wU+U+QbrKfKLt10L0F26aF6C7BcGsFB/qqqq/gBrBrAM4sGsF5zjWDUhC4NYMw8NT5Q1o5eherVEQvQ9M+/KfM14qwa8XCDBrF8k41g1EU"
        "yDWDPAEU+UN8P3oXrhKEL0PpHnynzdy2sGvFygwaxe2oNYNShrg1gyg61PlDXKl6F/6AVC9MS/j8p+sQVrBrFLrMGs+10TWDnm6INYYNBVT5du/t"
        "ehePgA=="
    },
    {6, 1, 5,
        "c3M6Ly9maXh0dXJlNg==",
        "/jgfHz/BQiT1kG642dRrt1TRYWXbosbtguwQNoOFB/qqqqr+Adr1tACCmJyk5yCBFhaZ38pq5RHDE6Cnyq2gz09OnCW2AxZx7LE37OoibtLSmC8p"
        "hTOA3gTXRhSJhdpaQOCTk5fGInuz6ILTjqBwUanJuK5lCGurCkOuEpH8cG50vKR45Br5tR6vo4UOHBFAaMlDOu7KfXRgi18xpaTPa5Y5fGK7bz6I"
        "/QBgZSVGf5nTfqqwQmxoMdujpeXv5dB/VkYC6etRn7UE16HnRf6vHKQEAA=="
    },
    {7, 2, 6,
        "c3M6Ly9maXh0dXJlNw==",
        "/ljZE4v8Fv7/5JBujRtShLt1TXfdtduvo/p/rsEzVGUBB/qqqqqv4B8LHHIAXoEfhr7VLqHVEVF0oCiawm1y6kHSs9Tmi9RcuixcAIZ3rO6KnQ3m"
        "OroX5l1Ye7DO83b0Dhuc90P1iCgKkIu5zecL4l75t/4N/sxsTGIkVWpX6r1qRxSfG3sVj4pf+s+BIH0Tv2F/ir3fer0otObZRXm5WobQssi5SGBS"
        "sMhENhiciwdIHp12pggP2UPr6tg07krCpUGtt3Lzr1Y8YimyXv2i/4BgfFmEX/gzKnrr0FOFFLMWuro/pI+91m1pC/guhOC/4HcFD9/lD7/naj/z"
        "egA="
    },
    {8, 3, 7,
        "c3M6Ly9maXh0dXJlOA==",
        "/u6VHsS/wUaHYrXQbpD071Frt1il03wl26whP6fC7Bef8caxB/qqqqqq/gAJFGYsABIv7+yCnc7+kbLdYZahBygFvsGQIE8WEV462nTAhrHE4hlE"
        "NrrtZr+m4Jn5OBt5iEvmwfHdyh1oqvMCa3YUqaWXO4tWFSPP/EV+IAjjGdhCzbZ17ArnfuGPzKf2sSz0T68aqpKCp26vdFkfF3DHr+Ou/X9/jbCG"
        "5EmvvyvgJx2s1SSr5iY56Omjelv5etH/PLrDjEPSLDh8B5rvgyoithWsMsDytS8pXv744KRnqGeXZO5mPjb3z8EZcSI/kibjlLBmZZTjM1/oNPiA"
        "Rf8ZlEY/jpmozOswSGfGBlHrpxL+vh/V1ku/HsGa6LVkIcALBJ26B0Dk/gUjmRCzgA=="
    },
    {9, 0, 0,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/ia2p3qj/BNSwDlZkG68PK9rZLt0NKEuHtXboC8f2louwRUtxoaRB/qqqqqqr+AV4dEbmgDvjLz/urYnyeSlhCqpTriWrEMzJ3IB5TpKRF49reFw"
        "8IrWDGle0tUh+qlsfLyLKrMeJJeZmIMby7y6sswMCkMEqqpC/2j7ITc+4U4aBKSaiG1avI8P9+xah60tKvntdpHry/xPiOHLEZqbr/y8/vqvlsQk"
        "rEoqRd62lqtnIqcRIecaSnFn/y3v8PD7ZkhpytLakWmpb7y8qymEHhmXl+iT+8tgmv2JpopFSKJ65MNplGNVfpF+GsSkirR/2vWPDtfYdoelLSia"
        "D3aQa8uLTAnh4tq+a248vD7aotXPpKeMKoV3/hetAzCGwQ3jKkpBUScs7/Dw+gB4acbS3GP6uSq8vKqwW9wRFZsYuoHL+sqvzdJ6TgCqpi676NlD"
        "NL8FDhUkpLqv6ft5Dw9PgA=="
    },
    {10, 1, 1,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/oJON+7zP8EbcHkiNJBuqECYYeDLt0AdODY0pdukLy/x8dLsFDy5HLwRB/qqqqqqqv4AtbdGOiMAo1zYP7u+kpy3oDKCiAjZ64/3b24v/BC4jADc"
        "jwry9W4mTDzcqQHgRH9Pz1iIOokflevaU5QtYyMTpyQPvLv7Czj1zMuICIOF5NFf5ublf5XscDzL8+G4B8g8R8L/6G7yQ3Sy4o1kO4+YGXAhDFSe"
        "MjOpD1XUG6+6/B61HziIgAjL7Kyv7W6+rxXWZE8MEbOrqOKlhHr+Rp6TFydETv/4H/nhh+Zj49Ae4y0Iwry75bq8mYyUudKIyt+88Jle5o8FM6bc"
        "PNzww8YjsMiKXlZ5xFHyGnBygS5LmyIfH6n5zjwDIpOh/1tX/7vrwmBfLc4IjBug52JN7uD79ybDv43P5q03QTaEpdBdI42ZF0c+hptvziHh+rvy"
        "5LxCOiHoA/sof7u+/IBP2RGCiEb/pAjq6m4r8E8uhET8MYukHA/mXA/d0FsCxH9rAuqKMjgflw8EZaRBI+LQ/sq/iNu74oA="
    },
    {11, 2, 2,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/vmQ3KfM2/wS32NihdTQbpxNkvYtbrt0HIicGsnV26xRHv2DXy7BZX/ERjNRB/qqqqqqqq/gBJEBHdRSAH9x+7+zP0mPL4yGJjVAPayjBg3UV9Ef"
        "oCD0FlF/12Dstj25Uwr05lt6+pCU+SotK9Jf1UocY5GZmKPzkbtrMM64jQFJH42EaUbJoKmY0kC9Q9ZS2rqqWd4S9Oda6/kf/wp6ZIy0gOiA8Xkx"
        "iVOKdlsUGLCghyhLx4bR1qrBNY9gty2FpKG54SxxzZZKvPvYb2Z63kbLroZUlP1Eqf3J6Pq8bW5sSuVMb6uK7mu68+o9Gg8RFAajEz+RgJ/dZI/N"
        "ZtCjusGqnlrfUhoHWMy84IkAqa+Fuwb9GyK8oZQXfrtBAoemJQzv2NvbpOy9LiveTzIWvQP/4QDhDSK4byYMgDlJj/4Ji3ADqxGgo2lr4Mi9URuf"
        "MHw+SLJV+JqbBY3vmAmYWx2OySUtTesIxHQRHXxm1yE5qJE2tc+qB6fWCd+Kj5tJv/XXJ0PSrKQ+8DgVnzkVq/iWHfiAf5mMfDLES/tNIOu9Ayuw"
        "WdsFHStPEbqxD7/Wh//t1kd37S4UlG60VI7sqUvTBZjk9MhqNJ/g2LivlgjjgA=="
    },
    {12, 3, 3,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/j8fDboN+T/BAfPTjxqcUG6DrOjbWvSrt0MaSMAVOGXbqMEuvsITyuwSoMFxsThxB/qqqqqqqqr+ASjJzGb9tQAz9GTv+PF7aGjzy6QcqfrIR8TC"
        "cReaDRyXAvS4ee5YFbc5Aip0K5xR64Qux1ZQCcTv2UKoMlA+OYqIl/PtVOb0aj7bOdOWS1UwIgccxqNCLCfb9ODnPEktcQo4mktrzRdRTut0U8AQ"
        "pN4qQ07d91xkmnFPGtWbpdgPWKIsFnMhJ6qzWmSpLxkcl+9ezfdZS4CQeRe+hxD+WwvIWws97vdSv2YwbnqnW0yWIXzucnTuyBgDHn9StT/tC/Pt"
        "8cvpPHKaxRoqgX66tC+RrNx/B9EQti9Er+u+5f5Mp7/rh15378RvgIm1n/5L6m0kSYvAAu5+4YQs/PbgSJnBrrvI/bFvJ62q/E9zgtJTDL4DOtnl"
        "+hojY9OzxO3qiNDC94ERSxlX7OauxKYgipq8GNo4R2tr1jIQFI28fY0uiyOBbBH63e74G256+3fvIROXoJ8ckgh1hu/pSM3vwdlyhtZNN7gG6vxt"
        "oVUid8S8IdfHHUcHzn41ad7H4N1wemXmY34FI7fvcZmvuVRrCp17+jF/+oB7mW0aUXXHf6PPAq8yTquQR65Jx1F0MZujPWN/YA4v9dZM/ZzcSSTi"
        "68Y1/hFYmsME3Dd1QzrVmv5MvnifaWUlAA=="
    },
    {13, 0, 4,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/qKhJ/ducvv8FZ6DpdII/BBuo96nge2GiLt1n221xMaPFdulS92vjJ7SrsFCV8XH3l0RB/qqqqqqqqqv4AjAhDGI3b0AzgW/k/5gw9F9QhsHNPWE"
        "nEZU4suDDcZGzBnZkfKzwWI6IWvkRM/0obP7o8Y+X5g3pzV3r7uRX603GwGXfqugVsP5wk4BdgmphJWs4A4FSivn3MdPKL2EvNQVFBjfd4RZIQqD"
        "QYLa353g8+cypjR93v4mMMMLmwlEZ3tWvCqWemCBnh2PS+2G07IWW4lI5U4Yu7I86yHp33pHV3ne3TT805BQ/WcK6w1IP4zU75mqQ5npXkwE3iju"
        "8HjMWMqIdbs8oHDAbHbgEAxPqTwVIKEiX4Ve8/orZ9/ax6EJNHvzFEYOtSv663u+BrwRR/W/H2w0MXz9ZJJP2cuD+1oK3s3kZPa3HeodQ9NBDRfA"
        "dxhApAUo3Z/JSqQ/k0Fgw99iRa8HM72EnJJjjUoDp4ZHijmZAPqxgWI6C2gz1O/vobP6g6SeHJqPpzV23OgrX82XGwH88KowVfbzwE4BirophB3s"
        "4AdGIQ/n3kVPKFFS7VQVJBzfZCUADAoAkYLa+4yjs+M+JjR97+AFMGOLmwlLJD0qvCyWemClkbI/a/7m03LmmvtI5Fkcv6A/owHp115nX23r9TX8"
        "P/HQn8cAxwVIT4zUwJmwg5jv3kwE/gB58nJEWMqEV/kMoDKgbHbqkFIPqhEVIK8auv9e8/oLZ4/d01EJNLvzFHrujSvijXm8A3kF8/X8L2w0MU/v"
        "xJJDWcuDIoA="
    },
    {14, 1, 5,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/gV1sREXIia/wUv/ocjdXNkQbqhXOJJJBJMLt1Krq+7uJERl26Jvv6wa+waa7BGCzH6vxBBRB/qqqqqqqqqq/gHOvRjcsVFMAIK7BPnyn4Nd51bk"
        "XKYiJRmZyv3x2LL0L9PlNayMGRlwNTQFNPokkJ+qqk03Wv4P87KQwcQAVwS743M8cctynYQ467CqqqmdUaSuhHHgawB8galQnTV2Py3jFJ3rh0hN"
        "+d+VRJptjUOLYyQozri/v55ApJJvynUvqRFnnd3TdzNcqmiFML0K4Y2SOZk90BTtr6mzT/Gm+iI/mZH5tFvlRWB0a+JFmq3iqn2yqnzqcxM4kXd1"
        "F3dx3/65H+DX+aSfuCcDVxjJoUFRe5sUPk7uk7/4l6kT8OQQctnOTZ/lHN+U5WU+/KTJkkkREHu7UuDk6pPlOQp8//e7aaNjJNBBJ9d38rU7u193"
        "e/oqIGUYyZEBUoUZx1J4NeZJIkVwVuQ7u6KIiaRS5RzYawHlPqESGNdOv6Uv6hPb6VxZ//4xEW9/umivYyWgQbX5/AaP4Nb5rH/JR/Q8Xd1FVUxU"
        "K4MSuDWrWDKkMTPRG8+xWcsQf9pf/MzfyM76HJRbRrOjzMg7zeLu5rJsEU/xu4+3rWRlMERSuDb58+DXEDfVSQUtYdBJOcyVJSzXnk7oy7ujsAJa"
        "dGgQZFEnyD8vKfnQsYNIpxjeZmoRHgiAeUeMjlrtpmLSa12Xlu1v5FYmSw/oE+S/vf93eoSEL0la64FFVgtbevfZvBoLANYzYtsJmaS7utyLLrH5"
        "8o/0Jv+AY6jGc2xjKkS/jOPrmZq1UWrwR5jxb+sQQTEbpzxv5rH5rA+N0ygS3u5kRENW6fJ1+SSqSSLjBCdIyNyI2c3R/rwrBERciIjigA=="
    },
    {15, 2, 6,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/hQh/5rvpaWD/BadxEiHxt23UG6ChKkfFQd64rt1YyS0wCQLSJXbrHh/o5g/N/OuwTO1xNd9Ft0xB/qqqqqqqqqqr+AVZzF39UV8/ABetUb64vfr"
        "nc7SSAuiQF3Ih4N11767C5trW7rRfEl+jEjWC1luzDKgLHuxFAdulpPOmmnjR2rxGciF+NH42eaye9rvoz1xVuunUBt4GAqDjSWUTQYzHLdvuSF/"
        "3YWzlRwF7gvp6lfg1ffrkt/KU7P9gzJGwOkNe/pSj36y4WpoHGflIwRTgahOG1DvNVtAQeJfg34OfWZE8QE9D8PO/Pef736f7kQE9FJIUdRvx76q"
        "fyrevKvpBqMRkCMR91ROOXFW+l7foTt+B97/MGI8va23Cd1idg6OmGu5hzDP/w+UNTPIeU/dGJGz1GgQe1D9Rt1EgexIW2LVNEuh5+EF7bKbRw+3"
        "nAK1fojSDS4tyTWhEi4y+mF+0vv+fXPXepqI2g/inqKamZA6TcfSnRG5mc7LQ4GCvPfzSXdUTbHSZcvBeoHvvqxc29TAiiH6WffXHgr+2dvIWLyb"
        "58Cw4vk23OPXM7m0O8hnu/0sXaR7Vtf+Hf/xTz/7hD+5GfCxyrLFF4UYiqddqHBesPDqwUTIdECIUTFcRYfkk74JZf47v+Y7gO6iRanFhGH2d9ts"
        "EzqwYqchTraf5+l6yjGhduhvsUodT58Z2xCCK80KKkihM6G3ERSS2APUY79DRizl16xqeHh2XdWlfKVSNVRY4mpIfNzhEoyyA8JlkkgdM6zxcRZ4"
        "X/JVYx+95rD+eq6V68xNHTR4Oar5hVIxIQa199qlh8iM1T/dfexiryR8PFV85vOThBOivHF+vX5SEeX4B8AS0n6mJ6rXz9IxPobc/IBti8XRXxic"
        "/Fv4ZX69BqqmC2vQWD+RzOTF8d0TuuYM+Y3H8/l/pdQ9kdCItQhQfC6ARF+Zc/1p678FpZOViPRTNK+f4e/3CRaL4aGaAA=="
    },
    {16, 3, 7,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/ssTYMq7+glwP8FxGsGHioB+e9BunZRakJSABoqrt1NsbI2SKPvE1duo/p+Y8J+6/gLsFOe8c8V0elFJB/qqqqqqqqqqqv4AjhsSFm0YphsAEjbk"
        "/+CG+rGSHdoyes+6kmO6Rup/u3C/VHqdQMEa8gA18ru5j/852j6+TkGhJOvCXC7JrQN+tImwAgBu6Mnt5keeRnL/Fw1ol01i3oqC0xtCephuU1Yd"
        "fQ9c68jrRl1DZvL6Z0BHuE8tVT5MC+M/Lw/m3yFG8wljN6U66zJoCniLWD2Frg4cf68uS3S/glsKu9XBq+REWs8qm9ALOlnb65Up/7v8+zKP/CvM"
        "/JxyKEeI20QpAcWuvb1qIZxrLHJrBxs0cQHEkSzwEUP5vp+1Yc/Q9e+67oROHzhvLybAN2mc8bXT4MCOBiJx92OAVK0AhibWWioyLwFHiLmsjjxj"
        "IQOasuirYJE08Ys9fHrcU9zwaqnte7GS3b2zANPrx4Z4MRLDulqpjxaWYF/0A1IbWvnT0gk84FOmorDjsEkKBZeCv6JEd51syr+fdR83464rRlzZ"
        "nPbuTANmuQ74sNnMHvhiJx/GjIWIMTNEbWGiiwNw9cGIjMjjxgY5iRu2T36JE08Mst+Xned7Twaqltu7IR3I2bANP714+Y8J/Bql+pRxaEcO8UQl"
        "scWivX2rEM+rMiJrDRcosWIZkYvGMUT9mz+q+F/76X+6ryCQffl5Bu3Dvh3fGKsl1EVpAWJ4e09wbL0GdcZ0Ktc5BQNEHkjtfziDCTCWvDKHuGl7"
        "gsUI+3xGz6ykLjtvnTCTNRGHGtHiVoQYUfWlok2gw9dCgE+SVVsU3i8X3KlkgN4npfDqsqveBZUUPOvmX1HSaK2VE/60krL+PY/Xl7HPX/kvyeWa"
        "td1FJ8k3Jo27+MjDEBd8pwov8RBRque0hqYCibBR3ecwJGuipckN0ItNnHLq0E6LFulW4UceGn2zclVQ+Wln/9oj/ABdaEWcKkfU80b/lWOr2Tcq"
        "wxmrkE8qsfBtcTDtcauhGC+GxU+Oq6/d1OKb9nFwECn4TuienwldVe4QlOsECy29jrGFW/vA/jc51LrOk1JolQA="
    },
    {17, 0, 0,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/ll5prw8Og8PK/wRo0egpKS69reQbq2xS60JSIfn+Lt0FwL4DA4upqal26WXg/vaS/jo6i7BGjS8TooMa+vpB/qqqqqqqqqqqq/gGTd5GkpJHy8v"
        "AO/87p/w8O+8PC4hyXj+CtLSr0tLyeDWpaD8vLwuDgrnsKJngqSku/Ly8nO21mknDw8Tw8PbnNvD4K0tKvS0uZKMSVoLy8vA4OCuPyikeCpKS68v"
        "LuQay2aS8PDwPDwlqMCdPgbS0qNLSzko7R2gnLy9Tg4NY/LGR4Wk6Hj6espAvJZpay9JI6GiWpwbw+FMDgkmtqOSjlHLEENSXfn51j8sZLTWhodH"
        "5+SkA8lg9JaWllpaRauBvC8l4eGweHg5KuUcOQ2trcSEhQJqxkpNW1l0DAwKTPyWB/n56fykrPr8W8I0WhKUS8uEUqpRxer+/qoOCmq3HHWHFKSl"
        "EvLzEM/B6G+PDx/Dw9+P4bzjmS0tjLS0XmjhWlrLy8hg4OIfeNV4R0pKUS8vFpysnoeQ8PDcPDw2dB9OOZLS3MtLReoPcqXsvLymDg5F04+XhnSk"
        "pxLy8mvqq8h5Dw8Nw8PLdkDH45UtLcS0tJ6k36Je68vKIODnXTn9eGUOBrKvL6q9rPyHjvLUwjo712TfbjkgwMyqamrqT/K06zU0IZ+f/dOP10oI"
        "aGuufj6r20/OGulpaiWlv3ZF9vKCHh77h4euhL8rxjra2whoT9w4/WWol5W6wMDqvfz8af+fjvrKw/9EX2PsbeXseLj8S2vy2ivrqaqgpKvbHtR7"
        "GkpJHy8vE9/ORp/w8O+8PD/UJb4+itLSr0tLhTfdLaD8vLguDgiHsv5HkqSki/Ly4W08dGg/Dw6Lw8Iyxlcj4K0tKvS0uJOM9dovy8ui4OCMOiss"
        "eypKSb8vLiTzh0ab8PDgvDwjrQRDPkrS0m9LSwk9z9Wm/Ly6Lg4K4+J+h7Jg6Fv68uJPOnRpvy9MC6OCutBnA+SMLAamp6yT3H3LaVNCIfn57j4n"
        "6LcGhoW35+Wk8qdA+paWgNpaW6sOcC9B4eFoeHjZOofcPq2tqgSEp2KpfppxeXlYDAweSCp0h/j56PysrfqAZw48UhIUS4+MY/p9peqc/OoKCisw"
        "VuuFFKSlEvLxELq2SH+PDw/Dw9/N0vjjjS0t1LS00q6hul3Ly85g4OS7BUy4ckpKXy8vJK/qfIdQ8PFcPD0PgA=="
    },
    {18, 1, 1,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/uNgiRETlyJyJ7/BCumTzM3MmeXekG6xKHxee8MN8v4Lt0Hmi/d4hD4Q0VXbpZMQ/xb4vl290uwXfbFEziAxgFApB/qqqqqqqqqqqqr+AJKjEUDO"
        "zF3J1QCjDLk/xkXD6JCPkvaKbPZUd7Yu4u1fkP+bB4AZ+VEVEmNjliv80CIuCACDEOTmiqMke739dxfe/o2mcoVoi5URIUYBDFGl0Bbv+v/Xn8hg"
        "hqP9rA5HVcHpoUIPuDJcJeZOlpGadsesHktHhR3g7luQ3btGl4nhwZSTZWOoq/xeISJMcMES5P3aJRm7vfl3Fv/+g55zkIiKlh0R1jEJfoVQbs97"
        "eee/0GGkQ7usPMcW2VytQt+gFVw8Rm+I6R52u7Q+i0N13S7en9CXuF7Xj5nZ8RsHO5qs9H4gIkxQBTPw/d+x+b47/292//jHnZbEiEiRDRHUfyt/"
        "ZypuDvrr/762caTMkYyM9FXfXxzP35KfxERP6olp/5C7pX8HZ3v97p4Fp6eiW3GBmKgxWWgvs67XfiDjBBgkMI30WzEhulu/aX9yHuqdVlSIeLAe"
        "EBxK+6+nKm6enVt8+p9rhWypD8zqPZxcAgMb8oxkxF4QiUih5o11dye3erruHgS7gKJbadmeTxFJaeyXftRyMuJmCACwKCArUae724fxdxJe5plW"
        "1oC4iBIRLEo9q6cK7v79X33yjysHaL0CzOoNHNgiIlr8mmPCXhDpCLvuXb9FpLR6ss4uK7OQ4tuo+B5NCVEPapdOifIiUmQCAKjqJCKpr7urh3X3"
        "AH7nndBeiKiMEJEiQj8ph77u5v/en/fpMQ5tkULPBE3l2xEq2nwa48WmsJ6Kqmxd/IxUtwcS4exHs/CTf+D56f0XkP9qliaIAyICBAFAi+rlpOAI"
        "+6OXdvdC/A9s/CiIhLER0R8B3TGItwbo7/+/5Km7PmxA+MwFXdX+gbdOXCE6RCbojpm6VtHM8mB3RN7t4n+Q0Rt5NhmJGROXJX8WpoIILgIEgUI3"
        "6mTU5WA9p5cW92j9L/T/u0uEsSHB1AHMD4/jD+hv9a+bqar4fOhM/IVa3c+BsxVUBGRMIukMkPpWmAzmh3Nn3q3ibJHpWWApm5CRUJUk/h+Ehkgv"
        "IkCgSDcqoVLlYD27sxdxaDkJtb2LSwixJRIUhkiPznsP7u7x/1uLm/iB4EwsxRDdj4CTlTiP5HxH7wiQ+oBYBexHS3ccLuLE/6leBqmHmKjRNWrw"
        "T403GiojxEA4EQuhURT5v7v/V3l/vdG01f+KiLsRHhgi6o/ka25u2eX5frcEeHP2TODTGF4c6P7dcJ3kWl/JaehcgA=="
    },
    {19, 2, 2,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdA==",
        "/sPngXpTe3sEMBP8EiUpJaV78okY0NBuhA+Wk5PpFfNtMrt0WsanG+Rz3K06JdutB9j7J3PPz+t7LsFepVxyTC3FTQzpB/qqqqqqqqqqqqqv4A3F"
        "GRHQRHEkvkoAf2u9X9x7L/ms+smKCh+khVKbmhg1gym+0Sn7qwvbikkUkkgaIF8/FB96X7WxWeWi1lbZlSMAZCAyHiCoP0Vnq5r+dETOW6/1Vto2"
        "4U1KWS/AlyXHfLVQRmonngqmyiu5ed5bNumkOshFCR8Hp0Kbnhj1gymi2Sh6uovfik8ckkg6YF97UB9IX6XxWW2i1jaflSOQZKIyHBiYuldkq5b+"
        "dFTOW6/3P1Im4UlKea/BASX2fPfQZUomlgqumiogv9xaPmmkPswFiRNMo8KXXhg0gxoq2SwS/Qv9imslk14aYE+7WJpqTYSx1d361iz/NRKf9L40"
        "/ZxYdnRpmV7G8KX8a6vnWKp37y6sPL9qAR1EfRdUplGUks0an8qgv954rv+sGt+lwRNNy8Kf1KQ1k70o0KwNfJKbmqslFz4Td0+KUFhpqIT10F21"
        "Li//cRqEdL4V95whdlPoid5+sKX0K07JWDBnbSkuPLcEBCt1fXdflleEkg0qp5Kwpd4hLjcsGO6kZpNNy8GX1Og1g00slsgNfIz7muklDb5gB2+K"
        "UIQJEpT7+FxzLq//dIcCHT5F9479NlPoiNJMvKdsK0msWDBnE0m2fKI8BDL3fXdSgIFskn+qpxqwpd5ycKHMGt6kZ/FNy8HdKEs1gn0s9kgNfJS0"
        "+WEk7L5ib2+KUGALHtT7nFxsaq//cKcCPT5Il47XFlPotdJFvKdsK3gk2DBmG0mWfKKUBS4nfXdBQInskmsqr9+wr97ocPnMGg+kR3lNx8WtLFs1"
        "g0UusUgOvJO060Emrr5xZm+RUXAlG1TbcVz98q//cei/4z/K/4pV1l7oOO3iXKOCa34W2ERidLUr/OH+Bb4Pvr9T7EAgEFpapt2UvX78U0mqG14g"
        "T2p9/s27EhkFjwkukcEP7PdtElmg1h/5ZiuY03AnDxDZalzt1s8/Ya7O5z/Tn47Vx17oec32TKvCKngW0GTmfLULfOX8HZ9Hrb9D5EMsEFpK6tmU"
        "tW/8M3GqG1+gT2h5fkm5M5gFzwHtkVlv6pd0ElGg1hn5duuY0VArT5jJaGxsUsY+caqK5V9TDw7dx9rsPf7WfqPGrkgWVySiXSwKZoecXI9LkrKQ"
        "6E8k60lr6tnx5zdsd1Gs4s+8Q2l2reE5EpguQwrCsVk3P7N9mkgolkG6di8ZeVDrj5q5aoY8UK75cayP5W5T+gBd1eRePc7Gf2fMb/oW1Sq6XK6q"
        "YIeqEF9HYRqQ6HEku0kYutmjf49sd/ms4s+l12j+dCE5EVg2Q8YusV0TU7N9qkiIkwEFdhMbq1DoD5O5XY/kUD5L4ayH5SZTOwA="
    },
    {20, 3, 3,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/iGfFfhUmtI+qJW/wQGHRY2PMWvWdBBQbpE0vIA0PYDrX5prt08FgvAs1C24j5cV26nDjJ/JsbP8MYSK7BIsVsRL/XlH/BzJB/qqqqqqqqqqqqqq"
        "/gGW+8sTnR1x7CMKADOjVbP/Rz2f+qfvaG6WmOy1p7b1F1d9oq/yDBkn6KYB6RuftRQNq/YhCWugNaeCfnS8lJAQnIgGnM/MGgwP0zq5SUC9itvA"
        "G8a5OIbgcoCyxfuPrD3C7gs3CGiNySaO8Iq/Y0NHkMH+I6lIHt0YPuE5XtXFgwzI2+HpyfZWhcHV9XIvoa5gsZOEn2GQFx/evOUSaQvCuHWoIHfC"
        "mMfjyoy1gJa3Rz1Cl9Ooz35796M8hlLOYf9QkLG6ol/66DTPMCrvD7+0aKi/WfzKeoZclsY6A7T1p1FGwhFMZ4uZogYDV0+OJ3KiyirOQ2yDVvI+"
        "JK94ojSunPc4H2Oa+Guy9SCG9x7qBV5iOkWi3yznJVjfVhweOXKU9qFuD1mxbAFFMDtNcV/WWy77mhrP+k2N/DR/rFnGazScegX9xpa2K3mqvgoe"
        "uXifqw8QK6jRIb6DGCYCcfD7xsbPkszq/Ecmn8iPPaRRvN4vvA1k0abMNdhNYA1jKN6bJUhDF9eZ6XZq/28Wtnm6gYBDWEF6+MmOfT5Y6ze/NKBZ"
        "L4kgl3LL+LB0Nm9hTXgfyTsqLhHiavvcWxbL9AqJL3S3acilbcNGUj8dCt6OaUdyTOi9AorIf2aRiFMgarIdKX40akyY/TILH0lP9e0+A9rlqok9"
        "LfGukEJShqBYOnXBnywhx5QWVNvYR3aEre8TIdpVGKl9FM+Wupxq/DdniTgYwaSlQc9I2OkS8wOzWMXq2oikgw0kvgoKXhk+g75HjzJTmvohiSpv"
        "tMTs9SpAofMvNhTEjWkgNufIVFiF3tCcdcQNg811kI2SbuQjMlDBqXqR40K1z/eBMC+6kC5S0UL9KA8Pn7oE/g2qz7hGRoKcVDOlx0gsnGVr3YOy"
        "qcmyK/r3oqmRr54xGO+KEQ9P5xufjm1m+xYxX+EMN/4yvsSDVu6vqlgxjuHjhHSBk8ktirof406vE8SVq7HOqg3CZRA/u9sg9xz3ggOGmAFRxEXP"
        "zGO8Bqk0lgPjzm/32/ltkM4XI3oJMNArSU+CfQFgtTxUb8kYllHj5S/ufG3jggmCJpIOGTQ0l0W4zKk+tk/Ck+BVr3gn2r6bZ7Zp8L1g1C5Xv3I9"
        "MB6uy1ko2qvs8m8veBVRm93Ugoltb5lXYZErKUrLiTo2ospxtVfhMGZ49s9TorcH4ogsmJgkEMcIDUACCA+jGENFg1kkAJ+G7cz8TZmZ4/oXgkQz"
        "ECzI/1sVnCVC2E63IqsW6wt0uGnOz6ku8zBNakegA0ksmWQI/0TgWTfWRVYXoclKrV+63UD3givg9qn77bY5+Mzrv+8qM/+AWBWzx7XD9Ekkk0f/"
        "saAKaqdoNrjXoCswR+0bkW8mnx9K1RErp7QgT6czXf0k+M/F1p4dpya6/1wkUhvG68JAOLCPcoKzoWylBDRhTypc3VJGdg6k/k3C8O/OkuGElMAz"
        "gA=="
    },
    {21, 0, 4,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/qJ0oDdsosoDJ+uz/BSiT6d9xxByNxY4EG6qvNcbrrDLEbAF9Lt1Lyza/hPufm/m6WXboVVL/VY/qVi/nOKuwXQwschXxUwjGgsJB/qqqqqqqqqq"
        "qqqqr+ABDGx2FNFCCMeGwADOO24/eAz6nqvzjKF7oYSXMevG/1/qNv2XD9pUIwPwnwwWO3g3MIBtvLPgcgMZKjBvbye4kZdx7V6wDO9P87O2PuZR"
        "JcBfGoTwFSXYGzt50aLYFdCaTkYM+4QEZXS4KQF7T42Eybsqr4EZSXSFsCOGpsIiRJeT4PaOuywenKUF2FxJbe3wmlWhWHag6Iw9tBCCe28O9GhH"
        "JvuRxiBq9zGwiq+Kca4y5IdZ/fcnn2vW++Dr43k3g2IRtg0QWXQcPkQrArDlNE/ffTMCE6C5sltfdX60Bwe4nWY09D1QnMHcGjCbf9PoX9+dLj7i"
        "NPtcE/aRfDHHH48Y60R0GxELr7TisDOKoParTByrPGrxsSs2xG0PENoEfX7s5f2RO+fHX+i8/2uuV9eGUmvFhEywOaCPIa4+md4eYKrtXjenygcY"
        "XlPXfa/MwPOE4YAsUBhEUWG3Spp16ps5rVtvTxbjDvssBMMn2uJ35poB87c3rY6Y6e2KFQ679TQzEc7yfoMjfCEbccNzdiKjE60r506XY3GwwA76"
        "oo+58fqPsj1BTqx9JrvGGCde0SRAoDzNkQCVo5+oWjXI2crO5HGvGSykOGvL2COoyNxW3TXM+e+S/knjjrgPlmi1wcbaPrj0PP9q3kE84yUYfxlp"
        "kVUXmyALuwvXTAMxsnDTBjYqn9Cwf861+3zP8/kv28efKxzfBHFY8VliRZ6lr4r4MatCSKkFtrcxnyZEKzEQ7bR/03Ed/bz78ZUfz6M/MHX4ZmDC"
        "fXYCkNnz2CkM6a2bfUfe/axyWhWA1Wm+CxABCEeM/ONGuOHTKLx7RqCKiShmmMkHKU+Lr49rvuLEDGjA0K0tjdl3l3vwTxmNLpJfMhAsBJBgdgcj"
        "jOnm2BmvrHuWD1a16m8+QvpS1c0jUuJPBT7OPYfZiFDhZhsFNOFE6DqpYf3a5k434wiz7tsP8aVnaT8fVbLuVWBIUSfRmaQOUAY+8EMR7VmUxAGz"
        "PG4HWiiyGN6WDN/3JliCgC+uFeb/m0gXdy4MLsiyUnrC2nHqYcF6z5ziPAk/sLr5vUf0nv+v5z7pGg9sdjTxwgjHhsEdGo1n63Btqv6+sw665kTL"
        "2xFg1H5fcT59xxPvZm+D4P8cEPt4N/AQ0CxX4HLTGycyZ0Ume+iOEO0ENBSzR/Vzykaiwi3CwwhM8NU92SgyOZei2hXQnQ5HB3qkF2qEuB4Be4+N"
        "hckfnSfe4UzchzDEhukHKUTXmuDgjrs0cp0lGrs2Rn3txppUIVh3qBACLVQQgxtlBzRoRCV/wOYMauow5LIvi3HayiGKSf0zLDx61v3xbmIh94Nl"
        "EbYbEFkCGrLW6YKw/jTHv30x4u8DMca7V91m8UcHLt8n1OeccFAB3Rggmzvm9zHeHC5g4jWDXBX3a7I1ExeMKOtMNJsRELTg4/BzH+nwv0wU+wBT"
        "AZEoPsVpHxDqDH/4aYWtlX6nx0rouOtwUrHURtJxRYTEsDsRusSwPp4+/uCr7QYvpdH2Kw5qXe2v/8LzLC6GrcUYBGEhtqKacU8FMZX3b0yW4wL7"
        "LAT/7NHgN+Ce4fMdNyzvAA=="
    },
    {22, 1, 5,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/jo1Kebpx8PD/Dx+P8Fi5Zv23rG0oMYP1xBuv4adz9CjFU4o4gTLt1ezDUIv+DR4cYexldugzu/Fxl/lUY+Yo1rsEi5ccL/seEoEYL3JB/qqqqqq"
        "qqqqqqqqqv4Bfj8fr4cYaHsXkK4Agt4X++Rd/2JM/N845yjXsCrRxUt5S1y4996toTOfkdcd0hFjda8VgLfjyfm0U4bHnkkM4lBi7MVsqOEvD2oH"
        "DoubyH9SoIytwIHlAlPTntwLOTlbNd0wljda7lhYNyj/3X1pIa211db1argXAv3FeWQrhU6rtzw11RpEil8LDmitMcn2xZVM+EHnv6+4GBwu4Lvv"
        "z/uEk47D2EkOKla1xyCuTE/wRplcYqtyjUkMLZh4pLWXT8+H2t0a3XldUc0ghldar1gK8vs8i0o47L20kMCkz87n/9uP+rb2+Pjg+3x2xcaMAkcL"
        "DkRh/UV+uNyr0ZVq0gkrdairlRuX8czV8ZqakX1eUV79hD+mxU/UBJ/M8q/1ymUX6AQoQaPEStPTFJ/4tMuiO4P7nIWD4Ktq/ojduEg07K8GkPBE"
        "t/PKK+xV9UQozc4rxmivs6pZB6h5b1N0eCVauP0Xt5VxUj5ys4ipzoPiTfuEi0rq8IoPCGS/x9RtqOmPAro/Dx6/yFkb3IQrgpGUcJPTEitU/XN5"
        "V3Vb4z04ix8ZDOOO/Vxl1RpRpeSUJ3XyqwxV5V4mz0Aqh7SCXb/oQoQl+gU4PTE12/9NUiOiGBnIv75qnKHFDXuEi0kM4A7PCFRmFwq2xV5FeyS2"
        "JKh7jQ2+mZB7z0dNF4aCVC1i52P5Vhda6S0gij4rDW3XNEi0kMMA7LDF/9Y4+L7u+Wnh/LL3+nRFokbaUkStscU5L0QusFXqvw1rda6q0hkrYRWq"
        "USdZ8V1fcZqSscv/Bv/yp1/Fez/wQq/YAN7F/7cFBtvawoLEcn38JgS6ueWFg9v76mjyH66TOIwkksO47LX9VvHme2h1DF4iF0ArtbpYrUu4BURw"
        "dDloe2dkslT7tg1JNaym0glgdCHK+TdIQmsMG47L39H1Y8lpyuYfjp/vC22CYNKF7qU3Ct8W8qH3QoslT6NitFdczG0g5h9rWbvKebjX1tTtqZmk"
        "cvDn606lBE+zEyB5tbYNKFz4yqCl8W8bOHMw3+Ikxzn6Gnodpui8EqHK+r1q+Ek8A8LIXVfvDn7SdYAl+zEyF1taZcbUyXdbV0tGtLQWdoslT4/s"
        "9gl8zGyn9l8iHK/qboyLk8B8KqXVH8Y8+BBq/wlo/pfU+DRNKET0LkXl8ccauMXqslSq5r5rl8yqzC8rFxWbkbiJsSltUdX7kVf/Dn/T2p+pmz+y"
        "jQ/TJNKBCysQrU8e8eCRnz7+JR6TjO6/oXgYHG85nK340swr38OsGE8mcxDmDLyj1puyArhE/CIPbQDrfF2HlNtHj46oglSA5M6Vh0zc7DccExUK"
        "3I8+Aj3wO8GEsbFsRdAZPgv00rL4cPl7J9OAh+MQnk8O+WAlrpi1yawO60ll1c7DN+FgXXl5ltVymhv9XV97czDiNK0jUJ32OrlU8zROGCgy8Un1"
        "8u+eil7x/+PLr15P+/uDgcXlcxUNmJ0vAr349cGko7t3C6FDSr1p20QjDM80IOcQRrOFy1pNsPgwq4ikIcgIi0lk1YrDUeRalPTL4PAr34+sGEo7"
        "G0RG+Arx/29p/5+P/4BPH0R2PUf18sceAsY/lOiq4oiqlktq7FVqUEGVEahecempkfXl0bukEV/Lwq+r/l+6nU+l0sxyC+PWPW07nWwqIui3/vjz"
        "4745z5g+OpcEDSh6wPGPHq7oG0uY/rdGI7wrgrhgalnVawA="
    },
    {23, 2, 6,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/kV5PV6elabaR6O7y/wUMzI1G+VANYySscVQbozCleoXzRC0N0Iazrt1iS6KW7+DjVd5VIhl264wbP3ViP4n3/ytY67BJIRcVC7cSr3EUMppB/qq"
        "qqqqqqqqqqqqqq/gFflHFNE7FYHlFQcTAF6Fta/hSu/Zoj/sp97ThL1lqGxe8Jw4pFd3FcaXjKs9snrE/Dbw2wzHkMe8VvVUwe8LIL59rd94rjHf"
        "jKn1P67v0Qmn+FSZRMQW7NueUsbB6mX4KfRZ0qOjgKs98wTF0xAnFuBTcL0RraGVVrQzq0/p/rGFj2sySn22p8AtLYI3F5QuMLzFNvBZmqIpfPbo"
        "ldu8vv+ennKqC03ooirCvTPry3a9IA01l6Abnlpc5nWD7MYKwODiXcRr1VVZqM7UHrNdaalOdcu2mynpc5OBZi5gEhevm40z2HIuSo+dIPJnxOjx"
        "O2juf8St2PLnwvzopCnRUeWc0Lg8YHh8ZLDJ5Ztr16Lg86/f0Umch5khqh/k+/pgA/xNhP836v0YtfvcQ9l0V3hUYnH0UIhUfSohTGqbC2pd/uu6"
        "gCsfF7MDG8mLFUDhFQMdEG+d3h/IL2/7uE/6/1+WjPzgldZCoYa6fHX3uciVy7ouyno9Hz+2zQjuutQ5oCXb66EL/I4tiN/4OCZuhLCNbssDUvGp"
        "6lhzyosUu3k8b5vH5OW97jDsyj7OVttK8ryrVichSU+bXRHuqvmZlFTOa5Fh+PUPVYM8jHw3palmybFkDoXa89nknoVa1M4o52gpUCOt/4maBmG6"
        "g3NIanD8fSfgn1+9txTSR+CqpcpZSG4D4I7qu88aWUxrdUMJTMa1C7dNwgkyaq2w/KvBPZqxWO1dkn2Sp75n0DFGh66DTNhfQ3EW9enscgLP1BHc"
        "4dfoLCB2VmWE0+QccUNocBKxxNsb0SLww6d1Bb5ihVm16bPd8/1BYfyNnP2nz/sTn/u8VZ9EU3HEQlEcQulkcitLBCqam6o/+eo5nOtnGhOBG0wd"
        "FHwTEQvREq+7yk/KVj/jWV/8I6+YzACDbcRE0giOq07fV4iwqqCO/rNnBpiQrAxyMfM1YCPMB6HH9/0j20dmCEO2yjnR7vqoGrl5jEvy2EgMfxk+"
        "7taEORqLCiZs0L8Wdt14CLxxr6/B05/GVjzu2xVZsqfGDxG2/U1dVYJnWvgSqezCwslRPbeaxIPsnrIe/g40x6rHJiAaOYjsMomSgKtM/eyMcSGU"
        "ljD1N6rQf+arnIvu2b+kt6qZuzDax1+bd9nE7YWbGcnPug3Mgb3Q2pOShmqMQOUNn+Cm5P9nEr01tyfCZ9ndhHMIDm4C+6plhhGl58IaLJ7+G8ff"
        "l9uEHel5KQMySz0KtRYC2+Y5NtpuyVVx3ZIisvzFbvyTDP/H2vrQkvy0UI/sb6LEUVNkTeEUUitbYOp/metnmeoAW+rnGpq7FEQNE/+XEcfRE7+V"
        "ok/rkf/tQT/8O8+4r6AD8sN/87gMaz8VVoTeNMd+zzTKpJXwum3aWT8EbMJmXenHHftwQpV+jCud2j0sHv4oiTaGjqv/XbzHzg6e1RZCr8qYkgxX"
        "dt+PCLk8SR8Mr5YHc+fWTfZ5/KVVmbffA28pz1OzW/vEyny8CasyKtxBtMNtRU2pLHoUnwDVeemmp4gHuZ7/spLSgrUXwE60c9bUzpn39aj5x16p"
        "TCZ0562Ev6oZtHnAjtqcV3WUiIvbL8kJ5j3yObLQyxJqviqITJdBX2nXMPk7HH0F1iX5aenZvu8ple5u9ibHnEG992+CWJajH+cfnrqSHl0d/sMa"
        "CJ1tttZ436IMUNTf7ZVknu4Bvq61Svw7H/9P2/jYMvyAUpLUSGpMUUHkVaw0U/lRQuql+yshn+qCI6rwXrfnF9cHEennFccTE7q3M3/4QI/9bj+s"
        "p4+11oDWdPW963xYfNd16m6WRWcR4yQuqTXA231/BfgxnnlGjMkrJL58c7/kjG6WSDvjB28H8RH2gA=="
    },
    {24, 3, 7,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/qhPHgZmBOSYPuEUiL/BUmodKxsFr6xqtxFCEG6bZ6EtblNFIK6WP3vLt1r0Ux/0z6yz0oxXC3XbqMxb8iEM/FjXPlAEAuwUkXsXBntHXCHxx+dZ"
        "B/qqqqqqqqqqqqqqqqr+AEt1xvq9kb9NXGOw8gASOpQ+k9GviE1P728GHfCrxKD8PnoPUWCPBngFmZayySpy+yixyqRuXuNrEmQrmXC3HSt4tOhC"
        "iDQ6n9BwH5mpoF651GottWeT3EbmdfnTiEHV+cl8P7FDJnxAFFH3HJ2MXuzwAhFws9s49uTCatZhpwaND68lS1e+96K59Ov/4qJgsjUKKEZFMsYC"
        "KkyL355jY0ZJYY147UrMykcks04/o+qr9CUCNy8+5rO7WjE/G4CC1PD24GSXTrZDA8PrsPQaCPJrgFlJai8Wp6+ii5quRufoduEmgjuXyX3S9ItO"
        "xCijU4m8hwGYmppFqp1HosNQaQ3UbmdcnSgkHV+cl8/jHB+H1EPjBwD5yOX+zRwlHGs9sR9ucEatVhFxqtDquFS2qulua5tGqv9GJAkQU6pE510R"
        "YS6kdD75Yf1V5344FJ/Vqsv+I0s3t4p9vo+DncPx0cF7HbXCg7BvUA2OR28epeAodAykDgO7XUK7FkRaUMAyxYx87Kyh2vB4PrDJAqg2yXKz2SBU"
        "qu90qka4P9ZgH5S6IUrM1+OjvKuz3oNW8oJTRmJXtoyAWpAB7l1DJHHwGZ3uHYbRPiElj/lcNtcjqmUDqDa9by8zewaSxvHv7GUZcmZcXuYKl/hp"
        "3NkW1R9PjZBXx8Z+5o1MJMyteOC3MVt9bdzkeznStBueFvD7RCh6BpMB2WOTcIu/AqfMyrLgm5TUSaMkpbXcc0xY9i6qkp2mnoP7XJA2o2yzaxcO"
        "BUpC92aka4X9ZhPpRLxUqKt+KjHUvzXoP2ctZwRvCHtuzg6sgh7lVDHnnwWAXuXfa5CjEls/ldGpcnZmUHkL+3b38lew+Gxufv7HP9dGRYUeAKnH"
        "Vp2RMW0EVqqxBKxMZ+oQ1Nqsyu6vMUcVx9Ld8UOztF9BtxnPhbR+haBvpB2P8zcf/6phfPyvLgmyTUinMkquWac004xi7Usp3X/oObxWkyqwizaw"
        "IkBWvC91Qk4o//XBHpQStUuFt+Iy2O+TfsO2YtIYRsOntjMAKoAxjhlDAmnyITHuLX8iCj1BkvlrBZYS7GUdAKo1bRUkeRgLQ+l6aG4JODRaXueL"
        "m/qqVuEU1utLgPFNxacdA23rN4zK83sF4Z4NTa6Ui8gK1GhwnH87ZZN6K9uJ3ky7IHn6pxPtS/rwGzTDSqMISSWcn1/8SDsUsI4X/oWKJWuxrvi2"
        "bYIkAtvC8Fxk4yF+rKTqkSnUwFn7Qw2Ow3foHeZFAcUQODmQAAK0I18hNWI2/joSXpvP8i1D3NUf/LiZCS5mKVQKoF7aPg+NgsRul8aWspOCjazN"
        "ZLw9qoluOUBltL+NEfnacz4mxr/szav3sV4ZxxnbMYG0hG9GxRnKsjaqN6Oamx3mqrIGr6xxfnGPL2xTjBUasKTGW+n1n8Tjv/tI6f/oWL5Wpzr5"
        "Q3bV4tAhNC8ByE7qH//sVqikhUxJl7Il2K43duDeZL8QUjSDmAaAPkA0ghdWAWvjIKPoOz8jVj3tUP+XipBaZWJVoKfFzZ/B+MNNRs286St5PBha"
        "5ObL3RqopZNUFrNGwOEDFYcpOghzLuzK130Z8ZT1rbRYGEyO9GRupaU7aqFqOO+4WAa7JGT9ZB/k6fz39zgCfqsKS68JH9k0Sbu38o6XfMSN5Eqz"
        "LzQ1nR58EhOC8B2FfsF5xqVyyhn8hLmrYlyq8zRiPVp77ckjeMGAaDvkL0ohI2gekCoQfpXT4DVL1NUa+XeEAaZgLloPfk/4+J4IMlPuzNKXP5PC"
        "gX1O4+/SaslSegCjNNwr4DF7MhMhxjdOjMlyaR2F34iLBXHkCu8m9OuSWi7+Ny3vk/vD+/we/oBlN1GnEmx/iSUei5hGf42Zmt6SMqM6b63J3uoQ"
        "RAB0TlKdFcekRCuC8WulB5/qVkz4G25+mpOvzdf3loNVtCbcUHfMK8BO6AK12zJO9ujjTofoXjsEZKnlwbu2eMAGZi5nUv509ZGB6pMlNK/NL3IJ"
        "AA=="
    },
    {25, 0, 0,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/l+MSRb26RfpbtlpaqP8EDrEWagmGabaKloaoFBuv2NyzdM6zTrb1trdLrt0QrHntwWHcaeHR4twBdugmMP/Ep6frpaX9vEKLsEirWMZCW1GpaGx"
        "YpK5B/qqqqqqqqqqqqqqqqqv4BCPxkWtgLFSkpRiGlUA766xP+fkLPw8Wn88PF4n7vNcpGtwN3R3hji2h9Rt2shLK+8tE2lWtU8u9jt72uAdHmkp"
        "mgqh6ilmlBUqe/JEO8IsW1uk3ae8rLKvWcZ0i0h3hwpr+HqxVK3u9OsutolS9Os1S+siM4Sh8hlhoBqSgl2oFplUIy55uielvVQ6WkW2ekumpvrY"
        "hHh4u7SDtnSkh1V+2sALS+svVWqUtyyutGZ5WAMeFhkoqhCl6SVhpF0qInpWWkWz2k/lxMWlOlKuUIanh3gPh4ZrcHh9WKuG9K3Wty7W89s3TWtG"
        "S5UiQS6hqQCilt2qahhXojBqo+2loVXaYkOb2kqwrir4Tzh4Q7uFBkpvhxku+MaLTWtus3Lo1q7WskNiVDsSahokmpJA4W6hp0gpJtIt2j2qWlql"
        "x62jMpayUEUDhLlHhogrSDhOGv8EbK/Qrzv2uuz+rUr+VxEOAcShKVGh1ixlKhEXipBqQqSlwavGW6vjylqxRSbDcTh6ZEtniRpHB8Yv8N+y+0t6"
        "/vPyz+6w0/t41LeSmhrWgp6ShmGisojxRPI0XDom3HwsvaTavpDwQcfndJSDh7SSuHvMkskFbK31Tqu2r2u/L1SyN4MAwQqKJTKlahypKqPUjpY+"
        "QP0/49Oj2i/D2qwraZQTYrgoRshLhitLQuYosV60O236zMry4vK2yvo46I+qmgZSgFKSipGico79wfcWPBwg1jw43CPavuhfYcLksrSBtLSitEs8"
        "gAzR7sXrTSi9ryqvLrSuOawQ9IoaaShlKRCpIadgm5ofePx7wk7DxAnDwuuLx3IaIrY3SjNLdAtLatoow/7sP3rSmtTzYvL2uupyAA9oqtaShqKa"
        "SpKl9ox6MZEPviQmzbw83Fvm+P5xoooohDSgPLSit4l9jG1zrqPr6UmvTy69Nq7m+63j9YoWKChqKSGpoWaqf/OPR/57wvvLpf5Do6/exJbLcYWP"
        "BEsIextKSEZurTt2r6r0qrDLatLqqrOxny+sZVKjEYIaxpJVMTL5vhX/pD3PpSw/6l5D/JIlwrqLdLsIeDaox6dKJ+3xLT7raxLvKS+I17azr5n2"
        "2aJaGIIpKWggraKKmpN+R75aWrvEo+Lb5bDlqpZHaKeHAIt4WgsreKKv3VUX97byrrdM+vTrbz+xnd2m7aKQIagmgqZaGYrp5mWdpbpLpbj/Ozpa"
        "bpJlDTmoeIdIeGCoiIeKIduBVW7LavLrL9+qjLbdrqv0yqAaErIZLmoSYaGYnp1p37JaXbIlnfoupb7tqnbXqIeHjIR6Ooa8eK65mFaX9Laz6K8r"
        "HuvLb/2Lvcam4aGWISlKolQaK7vv5UWUpcJ7JePOvlJc/0K1Efmge0ZIeHukt4e2o52Fz2mNcu8rbrWK8NcfuIfkqqIqkk8a5akWoqmYvrwJv2va"
        "GEQ/pfpctb/sKXfYqQ+EgjSIdoS4uKG78F4v/ta+vy+vT6ttT+WRvk0kYqFnGSUqRVoqMXuv5yWrq8faoePOolusq0R2YXkYC2vEeUuRR4z8a7/s"
        "53+o0vPq6rf68o0/2SeiaqEilqgWUaBSkgsL+657vELIPHw8JYg8LTv2AbWYtksFsje0epS0ukmvl9YsdrG/W08vLK9rTuSzsiUtoaVpSGkp+Soa"
        "cnpj4aZvwoPIv8PDY9wry2RWeXErSEvZK0taS7QXW7s7YpM2jPLd8vda82zwyaGuVAWgYqvukqNSmieT1+OaSIOqvBc8O5A8OvuXwPuUCUmQsBi0"
        "ipS0qEirhBZtSr7PQs0urK8q/uTTPeZjUWYoBikhuSkWcjtgAfoQQ9vAqsPHI6QfzXR5O6gXWwsID0t6SHaXR79BSvK3tJVK0vJU62rx772c3gWl"
        "goNQkpsiGleblvEMOIOErHQ0WnG8OljbzNv0iVpwsrS3hYi2t3Rr5FZrS+8tVWlWrU8u9IpL6f4TVmkoegqh8ilmjYYojfp+O8Ov2lOj9ae8/IBt"
        "r4cVi0RHh4pROEi0V/pCzuquto6y9OutC+tqMFG64kVhoDGSolRoFhsVupCtv+elpfw73n6qek+90tq4t0h4t3SPp0glh0mupCBrM+svM2qUsqyu"
        "ssMFKp4ZlhkpmhCFlSVhi2/ojbpEWkWkWlskRCWkU4A="
    },
    {26, 1, 1,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/vOeh5qsPEM7w5xEPG8/wQACrakTizDIMK+ziw1Qbr+erir975gumOf574drt0RDCbN64t2SHSotItr126dJiPn628+L5D78e8PS7BQsCkaV8HxM"
        "i8rHAPJZB/qqqqqqqqqqqqqqqqqq/gALBrGjE6EejChxP6PKAKNeZf/jv3n67I7vl2EvktYGsqqxbuneohoKH+Haisy//bSLcbhHmuG757ht7/Cw"
        "MKXaAYoz6PCFs8g8ohul//u+Ao55DtGNcU71e4jke/tTMtIt1g2QDeLuaI9N+frSrUOcYb4D/nuf/vZxBxZWoxCLMI8AzzyL+iDe3H3YZb7pkesO"
        "6xLxN7k2h76Qsm4t3SHSIt8h/o9k3x2xy7G4Rnvhuue4e+7gEMCtukCIMzjwiPPIPKEI7fccJhrPeRawD/Ev8PuJyENZJiZyLd4NEv3irSjEbPHj"
        "dDtLnGO+A857nn7qGQwK7+AEizCPAL88izoAztl/0gew/5DvDusW9xeruJc0k1NgKN0h2CDfKN6MB8UatkAyOcB55brhuePuuZCB7L7ASvA48shw"
        "yPCxJP22nP8abn+REI/+bxD/u8QTKcYGQjRdLaJGIn0kS2r5s2pzY4qiHkurm44+rhEcMtH0II8QDwyxjIcJEk/Ded+Brv/4/x7/iPsI+/iXOpXb"
        "YyH9KtMsWSDRaDShnjbGtLuyOee7gDviOIgQAu6fw4jfCLPJAAjwCBA0tv2mm66PiXFuxg7w56foM0kMNpIvka3i1pIdJklqmYt0a1P7Qh47uYP4"
        "O88ZkCrZrCy98AsMkIC8CILLI3XQcb726J8K6Ajwifu4lyWU518vxSbQLmUuUaA3qY23Vry6qj3n2xg7gjyQlA2dk8EI0wyzyQ4I4Aoc9bHlZxlu"
        "qovxPoMO8P+l6zAFfLfCD5Et4saSOTKCejgNbWpL6SLeLajD6CnJmTDr3QyotvDLDpBgvgyhDwN0VBm4l3iva+ogko96fI8n1/tfHAEW4axBHJBk"
        "Nb2Mdtq9p4ot+pqMJoKcgJYNjdXBw3MMuOkEA0BaELWxzUOZT3uN8Ianj3ivJ8mwJX634uySLRLEEskGg3pYB2wqO/2jviGp4/g4KBGg9t1cuLsw"
        "ywCQcLANQQ/bBd/h/Jf4r2jv0JaL+nxDGlxjah7FMuHkTR4SxDa7gDaso6fqP/oauieCqoEXB08Ux4OxD7gLHAOA8RD/MEX/mc9/i3CW+o9gr6fG"
        "MqIft6DvEu4SLRDhG4Oa+AShabn+Y7mhneH8K+hqIDdp/zr4gMjAm/D6DgETGqRpcdw2vu/o57C2DKJ8W7ox38oO/jKhYs3OEgQxq7BCDPuP5b+K"
        "Gdofg6iGoy9mnOeHq4+ECbwPgM4QNTJckYPLfolqmH6TZr2nzjSuHbmu5xHhGS4T7j+zmXmCoei5+6J5oh2h/73wSiE0af/4+MA4wBuA+4/NAtrF"
        "6BEddr6WKOZptwrmdGta8d9qPv4eASIhrtIkNdWQYlzbn+2nmnm6H6GwhIIDVq/Pj4ODjDmoD4DAEjSqUICt33rpbpBml28aJs4zqRnuquEB6R0i"
        "G+Kec5tIgSPJOfm6eaIZof+FEColdKrwuPkMOMAagPuDjTLKhWmO/TZulgiGafcZpnSiGpHfGo6QHqEiIW715TW1aGIdA5/yh9p5uh+8QASCP1q/"
        "K6+gQ6w9mA+EOJH8tFD4t8t/+R6S/vtpn4ZGOqlF7arked8cxijhFGNrSYErybj+qGCmq7n6wqhxJDSx8Tj5HDDD8Yj4Yxk/ywUfj52W+xfpf+mW"
        "+fhuoiqjX4oeiJ5h5OEeGd79lWgbPUunhof6eLonuC1lMh92zxuDskO4PRgDjh+BtKBdoLnJe/kWkq7paA2IYhKludSh5IXeHE4h4h7cH1qBMcC+"
        "fvxjp+u+e4PO8iH3bvy7OSQwg/KLOMHy20mHg42dF72W6SLvFui5liOpV58J3kgcIeDg3j3+ybXvFTxJIe/H/Gi7oaw8eSIMM08bgpLj+j04wo4f"
        "MLSp2rjoiXu5N5I+iOuLmeo+toHMQaSZzp1OMaDe7B9a6N/Qnh74a4bPrhqDzvIly9T4qykuPKPQjwhB8trPn5ePnQm/lOdL7xjg+JbhqWAdCdlK"
        "niLgINkB/Mn1axKdyWBvh7n8m+A6PHkijDFvmLASg8i82HAEHzysydy4yBH7+S6QRtDsiYnuHjRBzI2kofLdOg0gHc9dWMgb2p4e+nuGP74b4kt7"
        "Kuvn/rsJKDyDEo8I8TNyDI3fi48J/pL3D+sA8PmAc+xEfcjRRh4i1GHRLUc/pQkCpa5ga+e55rvgOiswRu69GyswMbPIsRjwCDHroOm9+LiQf/Fv"
        "8f6w7o/90g7Ez+z9Ai3yjSINghMy6uj4WoqeW7ob3n+eG+EXBCbr2y6HDIgMrzuPDLHc/oKXwAGTHu7u9xEXCPBmgA=="
    },
    {27, 2, 2,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/tign/vNR/Xg1k8ctA0b/BMFJxljnHlR7BomJH7BEG6K6TO1F0vUMDWLztkDRLt0PUtiB+xqRGsGmZh9sIXbrzIJ/7jHf/4NYs/UENMuwWHSccYy"
        "c5xewYzGRewZB/qqqqqqqqqqqqqqqqqqr+ABZJmxhrbpGBrN0W6hrgB/SyW0+/KtL7WDXP5z2CGPghUEy90vv6MGsWj6MGuLgvypOUsCu8ivYMcR"
        "IvYIqvo3SZeo+l6qgaxddswa6fshqlsQOmtS61gxzOOtgjjANZBuPeI7+TBrNoyDhrm4Ly6TmrG3nI72DGECb2CasaNklWqPtuoYGsX3bOGubwJb"
        "JdQBwq0rtYNcyGvYRY8C1QXb3Se/owazYPpwaZuO+qkxrhK7yItg1xEi9Bmq+hd5nJx6XqihrF127Bol+iCr2SE6c1L7WDfMgjyCWNg1nF6+wjv5"
        "+GkGjIeOmbhvDpOS+DeajPYNYwIvAJqzo3WViAuG2gkaheduw6pvIlO1lheHrSulgzzIc0gljoIVRcuuN7urBpBo6rzrm476zyGuC73I62DXUST0"
        "Gar6JXmcvLd8qLGoXnbcGiX5IbrZIB56SuvYMeyDtIJYyBkQfrLyczl0ahWPh06JiK/KkxLxs9yM9h19Ak8BmzGqZZmIDyb6CRqFJ23Domv/kjW2"
        "/Ya8T6WDHvwayG+NxpFExE4nc0cGolx6cOtHorSvKeoLPc6rYdfrJPQesvHmeR0YsExxsahTFp4akTv5MvsvvmrK+/hx78Gkhv7YKZBeiPJ7GXZr"
        "FaanjpbKyUyTkdmz3OD2PX5ySwSMOT5lXZfPBfBZWoUo6eOp25sTNdZdhqx7JZ8fvBrJY63CkVTIPidxkwaSWnp8+GqhlI/BmAs9zgrm1+ck9TjD"
        "6+V9nXSwfA25qFK2nB6durE65WQeak/zmXH7QaX6PsQp0B6K8nMJNkgVpqcOhioZSvSBwbP8YLw9flJLRow+PmXlF88F8NsehSvpw+nTpxKhMFmm"
        "rB86mx+kG9ECLEKVV8gdJ/CTrIJa+nxLZKGU7xiZAzumDwbX4SSVKNP75GWVRPBvva/oUrafFp86sSqtBJpryHJJE/tBrRomwCmU3I3ie2042zWm"
        "p8622hlK1InBM76AlSz+UklWjD4+VyVVCwfW2JaJK+nxadOrE6swUaau/z7bP6Qa3QPsApGHyF4nbtMOs1nKfItiopSumJsTPRANls/pJJAow+Pl"
        "WZV0sHCdu+iScp8+nzr5OU0Pmmod/W0T/8Gs2v7EaT/cReJ/vFzLNUSnybRqK0v8jqEzz2vELv6ySQaqvx5XZVELB68dnokxKfPrE6+T4TD5pqU/"
        "xss//BrtD+xqkHfCUifju12/Uop/qxxilK2awXM9TJ6G78sklS196OWVtcawfoAvyJBin96Givk47oKSahrrbQPzwazLbkLpLfgpon8vt+N1IKfg"
        "sWYpSg7sYTPZCDsu/fJJRtafjlF9XTsHOgguiQQp9chgo5OVQDumpLaaQz8sGpUX5AKSaoJ6J8e6KD9SinxTGGLUslrE8z2Mi6Lv2SSTLR3o5cxF"
        "8rB2gOrIkOKf7oeK+T99gzJqau/kw/PBrgXuRmkNbCqifW+fmHUgp8sB5i1Lqey5M90IG3b8UkgjEp8eW2VQ+wfaByxJBin2xXCrE4XAM6bhNtoV"
        "PzwaxN7kYpHmgKon93jrD1KKfJgcYtS6WtvzJSqRo2/fRJN1PejlfEWesH6Q+sSQQZ9sd4r5GHWGMmgja+RD89muBe5Gax1sHqJNp4+QdSAn6wHm"
        "LVKp7XkzUyibNt30SSMSnx7TdV/4B6oLLksCGfbFcK+XhUD7voJv2hU3/ZyEX+RGguqEaiXKReuDXEZulMRitToaq/E9LqGjLatEk3K18eH+RRyA"
        "/lH65JMRm25RCvl+ZZ+77mD/hUJ/2agV/ESoPewKLl2jTpg91CX7h0Y5U6WNWzNKfRNW3VRJI28fLh9WT8oLbEMtSzwZNsaRphPjSMM+4hhaHbdl"
        "moZD1G6B6sKup8p320NfxmyQNGO0Mp7NsTUnwKUt0UWD1vXy5b9VPoD+9LrWk8GTYWkaqR4tHCvqYYenwnNZiHy8RKs+bKruba9NlL3cJ8lHRjlT"
        "qYvfM8o9C9LdFEk9b18e3+Z/yg9tQ6FLPBk2FpCmE+PQIriiGFp8NyWah8HMaqHuTKalyjfZQ1/GbJQ0YpGynq3QJSPAvS3BAoPWcer9vnb+hH7E"
        "uhaTwathbRo8XjwaI+xgB6fSEkiofN1CoT7oqm5tp02UvNhhyUJGGXOpi988yh0L1sUUKT0XH79f5XvaH21DoUn+GjYWUKr548BjvAYIWnwpJRKH"
        "x9wl4e5Mqq/6N9lDz4Q8lCSTqLKatbbVI8C9bEECg9JxWfm+VnyYOuS6FJ/j62FtCDl4PB+jKgH5p9L/yIh8/QBbPuTGYA+sfZTzxMHJTE/7cinu"
        "vWrCa4vQ1rQpPWtQW1fnUfr/bR+hedEethUSuv3j0PopAA/6fL399qfP1dXg7k4ul/oD2U9JDh+UXK65MpzNsVQlqL0JbUKL1DUFOb517aA27roX"
        "lIProUMv5X4886qqAKenypdM6n0sAA=="
    },
    {28, 3, 3,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/mgfOPwyFfb7tmB6tLgpP8EHDm8p3ovYlVs3JVastZBukXFE6rLBagMiV2U7xCcLt0ipRB2K4rTaI0yqozLgNdurNy/j8H+y2W+DsX+uLErsEcY8"
        "X6o8cD+EWsSER2mZB/qqqqqqqqqqqqqqqqqqqv4B5j0cuBMYPa0Y1p0VTIgAM6j9+8GY/Mtn+Ijj+/swaGT0D7RqJcr7fRswPRpclUWpg4dtgvUl"
        "9Eqt25KrVvoiLQi4kXpZUPEBoQuyjfIT5gy0VKOLxGk4bRGudVGJeGVjgZuScvnxOmy8Ddm8ExYa7yrjG291e/EPx2lixwO0xRViUeUhTjith3el"
        "YIVp+1MWfp8nrg9LPx+8rLxYr8zrIIhCVBHAzmNshnYG9XfqDFgG1XxgMCxISgHAbUFGwCGHgD5T/MWGD4NezJ1lIFTIl7Hih9Y7gQxK1nwQqFw/"
        "owTWY0j9xa/QnYTRPwLhpc1zWo06dFgpkg/cOpu5ordvrqLYiotXFDY7WJYzu+TfID+gz+VL+NSm/cSx+ucz+JYG/jx5eUc/K0S2/kSdmEWxYUb6"
        "r3Hq71eqEHOqtiyqG0xrVRmeUR3tsZh/sVYIsZ+1MWX70m/oeq+xvE/bxe/kzq+Ihx1IGkZuxvluYG9qPqjMQM/UxOFjolyx2OLUCM4AHrgA570v"
        "SAAEOQxJ1nhUTIhbrq29a7FxmqMVmQqJ63qxNRRkHxxSvYPQS4vwLcqc1wmx4/9bwOFN/UNju5tndt7WK4iEE1JbbXcKKRu86fISzAVmCMsNzHQc"
        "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"
    },
    {29, 0, 4,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/rIMMpAhIO2e74vYk3e3O/wXsA08NoCTIbO2uCoWaOXQbqLsAgo+rmxYyR4r+3dTcrt1IkWbw0z8qpoIXLUz5s7F26MKU/zaT/hBhP/F/vjbCq7B"
        "d3AUf2vcTVjUV8F0Ug05B/qqqqqqqqqqqqqqqqqqqq/gAxVXGo+rGXyXECUBHOnLAM5m9e/vR7+SMZ+JoJ/wH0l6JVRvmJHE60QzIHoNX4G8J5Sg"
        "T1r+LZKHsgYreMgtXOa1MyXmGlvWOGjlY/F8GLWI7hm2bcpZ5Bsy27ttI8h8vZVB2lxyzWXeY0EkLs8T+JTg7frKJXUohUH/nJiUUBRtdlYPXTsZ"
        "VEqCqP2wlwQoA7Rsy+GKvtX4Xyfr/Bmrq+jeMjcMCiVXb2tTxOgVMCH6z07BvBeEhE9faC2DEbAerXzRN1z28TNF5hbrxrjY5a/BbBwFmGwZoPvK"
        "meSfFdu9TqPKOz0TSBiE4sJ13lFxKh3vFPis5M393AbFcAVIf5zZjNAddfY/DVWrKlRKgGi9s5vEKsP0bkfAjj+58H89adwHTev+ujInLYgFVi+o"
        "UzXZFd0T+utMwRgTVMUF3WArx5myfLV/ETdZFrMzQaYWq/SImM6/AVU8xZdvOfi7i//klvnb1Piia/t9u/kcRWDERd9cUyncfBY8T+0ETeoURSod"
        "SCuE3+tIHWtuOSrVG1pXGkBZGXP7EOrhHC5lHI+8ue/4OG+WhM+P/r+wIj/ISV4vzH89ScHJpzL7nIUAp1eFZdjASkNf098RH1WxeRcTKk62KKj4"
        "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"
        "pNjFmEFMNEWIWS/suJkh5J9V2rxuo8rzPZJhgA=="
    },
    {30, 1, 5,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/hV2lXh3qxjZqaGOb3B4Ar/BahQEvGAOs1cB9cJiFhZg0G60Bl8lK/3jYC3T9QEQ/Y+rt1cNZuehMTEkHGhlncFa1TXbprtP/ejT7ABC+XIwfpcp"
        "WuwS4nx3uwkYxUzFX+4RFWFZB/qqqqqqqqqqqqqqqqqqqqr+AXINGbQWR2QGUT1RJHLnKACC84H512a/Ua0foPvT9plo5xwQEHiSQWMmxmt6bx3a"
        "rqlvHIVKIqp5E0nKnQahNHtCMqSYNSPUmZ14+aCbE9oScF5FiY8uU4Omm87N112BZ5ud/D6zDO+VgVz0S5YIAFCxDCRGtEPNyzUrUtqUrOa2bCvr"
        "OYiggmHB1xzs8kJS41IsWE9BdPNdV5pKgVfXhpFx7RqA+sr3mXiCSJVUoMPUdWeBdzeryYtLtB0G4pxkR+fJJHXEcXdvFrTrzLEtAkyZsXh5lFsM"
        "6vJwTkXHKeq21V3yeHa0y10STQaJiYn1xkk4+eIa8x1BHWVdUVDltk38d1sS3hSM5bZqS+MhiKCDZJlQMAW1VjOkRm4NUxQx5xgSf9xK+GA9/sc2"
        "f6Yjo+BCHfnsVVLFw7RRZ4F8dK/JG3u0xq6nLmsqCRrJyx68QbSrAjAr1RnT8U34PG3RHxh7t0QfAZF5+pFPveB79r5K/TPNfpGID/Srbbcs+km2"
        "AlAUQswVTbQIylitcbQB+QI9O46Jb4vTTT9vgVQSbbfWt6Q2WgmjF3FnGnKX7JG312az8f0IkqDv11l+DRqGG3SSoU92RGan6t1KrqLe/+eiQKpZ"
        "CinjGp3BrbMaMYrJvQOqmb1yiYRZTCn6REJFI+cxvO+Gg83d0/Q+H/2/9j77/K9dtwz5SbYAWBBizxVFtFjL7n58AliUhOfSPkoDPQggwDRSESY8"
        "+oJa4SIIRKdGNXNHtxbskbewDrPx3ImWoO/TWXRtbtZaYNNcXy8hsjav6Rgvtr+UipKbxm5XRkXhkPd+309u/2m9w6qV3XALjElcKPJEIYUj6erR"
        "2U2GQ4Y4Qv1zT2yqLSCV6kmmRuFg89UJVXadXF1mHdzuZnwAXOyEhtA+QkO7DjlANINQAmy9hBe0NFkBo5Qyb1byO15C2j7URFdnZCBjgqQGOdvu"
        "1FZgF14dDyGyNK/pmK22P4PmJH6D2P+z8xv9wbT6+fX+yxmR8bSMZFTdPxh5v8RwwDG4qpHazIYaoDhDrXNPKqplKpRHbTxD9REV4VzEQoYRCRtc"
        "Sf69M/aHkPtFv76JaZ+1WvPum1wBLJ2Om0gwZwGgkIJoVxJf5JhHwAvVo7ialKEqct7UXWoFF5RGGVdPZI+u7uwh6yI2weKkfIfZ0CvzoprBrPb5"
        "9ZbPP1CSrd2pRoxW/+r+BSGVCe7hZGyQ6/r71bcX///nx8vw/CfVPQC1HAWhfYxChOOJI1lAfmBZQDzjTL7aMFIFB243RvLKPhR9SJrqTSE2RLRB"
        "h3wGVF/lmEeYCsWDuJqUoUbK39Rc/kVSwAtcBx4hG8/b9HysNmeah0Kn+G4rVkU5739yk08u+283cNKo3VtFjCbz1vwRIZUJ6D4TukmGDCAwGaiU"
        "SEyqZSuVYcR8hqFhAHEA+Vnlhx1WHFR+4sFBvPUNmMYoVB0eTj1Gspt4TBydhrsbNn8D7CESYFchMlLBKn7SKDRg/yPeKUQAufJ+RYLAB1zHFiEX"
        "z/v8IK92a4HqvH+d2JAh8+SC2ahM+HWWyiMZlDeM1lHdIeeXuhRwAB24/gO/rQZ/4DC5+IRJfypVL5RE0yRytR0VZdHET7TxiQscceo9Kq8OHKvD"
        "06qP8Oq9VtKwkXuNEKEAR1sSUQJsBFpgZR1f5Lr7wU3/wquPlEVH6prN+OyUx89aqu3nawkenulXmjquwqrke5pwhgny4eLRqYDAJdrON3ToIHGK"
        "WY6kQ9b+H5VJDe7tfBV3McwVXU6j6f6oXfuufAjZJrKCXahlgRRFtM7BAyAzbuRB2a0w+xiWXlAdXYY6eEvSP1jBzyRwHgInR3hYf3SyeNNlWrtH"
        "TYrCrZ4URVNUmo6I2EXS60jr2bQrHY/b8dzfLv+pxyqgtsJFZcQ6729xvXL2t343YegQMIp5DaRDxv0flEkN7DYDo6wceM5R+HiUSNNxS3UVzcU3"
        "+6aP7UPQUV1lS9UTZifu54HZtTF7ETZeVf01hlp5y+N4nJKGEGNXxjYCXBU6UKP9jtLh1nWe53BWs6OmJuRJw35YRQrryO/JtT89j6vz39cO/7aq"
        "6nu6dJYI8uGCwarQxC2a2SIarQQhx10c4Ve7uMvFDBm8NwWjvBx83lH+eJJI0zDPZRUIEmayst6sV4EUSTgO8UEjMr5db+9mff3Sev+Oko/dN0vx"
        "sUQfEoogxlPGUQJfHHpQox3KjnqrxU2qxIVqtX3KtoqvqMxqT8fYrtHkckx57qUekgpGs+RrP7p2n4l0j/NAavlEJb7dOUtMAHCFyU+X+SotZ1RJ"
        "NtnjCHN3cMjVvNhov55WfH247YiyYXqi39AXQTCJGxjBQCx/SgYfH71wi3FW7TXit45a+O2AMQ+iyxTBJuJdd0WLd0RwGuPOfdLHTeLUlXJ9e462"
        "iu6oSJ8JV4rj7DU3R9iosL/fPsnrp9yrlkBJxcJDzvZxjPLuxHkySyxc84gJT5NwKj1nVEUWjjzltYxcY67ZbrPSMI0QSWv8TeYkB5aBRQ8QRJ1a"
        "XdUVaUuKpg8dvUnrZVZ9Nfq3jpj65dH0Hf3OOoBl9gAiU9oy0yJanjinvum5F2dOO4uh4wBcBx1YtwsVKuzgN7dm6Kiwu8S/inzMa7F99Lap9Jmr"
        "QGrjSbQJXCkaiIqu7R3O3mV7eHAMQILdP+WcVMQjrqlq8lIgjJRpS3QJskGywcAAC0CCCTsYQURMbpxdYJEEpF28O+sujwFV9Rx6udQb/e56gGT2"
        "QBJR2zLTGUn73nr/XsJ+0ZUPtXqL9od7+gBKT8R72fFG0mxp728aoaFHP5Zq6n2cqrHMmrtBTasBsmqQT1ux3t+sRaeZHyoORE0F8YugAH/vo5f3"
        "0t3+P4f/9d6fndO+XwLHwVEIYLDBBxNGREOC6IIM995Jw2fOdjPkuoiYhyUE0QaIqG5FIy4EdESF9Mddtf6X4LdfYlDR1xOM+Q53h3niAA=="
    },
    {31, 2, 6,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/jqIia5AO70yzeHm8c9wiwP8FBgjeBTKNJpvWy/ngqDhUJBukrdgB6Y0Y3t+VM3xZ097+Lt1e96mqfp8dDbEls0WwZ7hRdupwCz6Lac/kihP106L"
        "+CR7rsEY55RyNRcTSkNFk+bRYyPZB/qqqqqqqqqqqqqqqqqqqqqv4BXoexWq3cUs+DEVNKReSvEAXv7rX7vAy/sCEvxqur/SA8bRZ27vZ9jnf2MM"
        "xZWfptAi+WZqlZBOlflFkAfPjKp9QFI//dQCPxGKFxgGtX5YAMUREFJ1fx/+yyDmHI6u1PNxgznjWbJVZn4lq8rb99DkOuTLENr/SwkEL5+Kad9E"
        "f/nfAW4RymLeTEsAJQF4MDE4tAk+wBJHf4NMA8V4hswwL01aJEndbjyx1xEJbnL0A/ymAUuuW/F14RfWwkNr0fQ43bTc1N2X0SPbxI7vCXat1PDY"
        "UqdxeizdWMyDZXPqfaStEq23j7OvOhzn8GG4p6uueSAMUt534u5ZnvZWcshbWf6dIi3W5ilBBCmfkk2EbLjKp9MFIfnZQTNxFqN5kC9354AOWz0F"
        "J2cxw+yidmmobs1PJwQjn9XbJldnTmp9LPx1GUeujHENoPSwtErx+KaR8E/exbGS5ZymHezk8CJaG4PjMwhPkegRFFd49MA/WYv8ggX916p+nddv"
        "yh179JbX/0x/xnxUumcfVlrEfWzRBr+UQyvbTWsN23qWJZ647vavaN1rDRWqeRai/UWsijHVNoReStEa7/7rT+PhS/+GA/5qu3+SAs+tZ07vmVjn"
        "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"
    },
    {32, 3, 7,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/pL+25D+W/UlCj0pPUpcpca/wXb3xv0vSg1yJL4jbCXHXGCQbo5zUh9Be4Ef1gf4h9QVYV7rt1mgYStAxCRbW8JaYmnh/h6V26lmkS+exCv+9FH7"
        "r2b+hs8C7BYZswxUL00TeTJEzY/xrqqlB/qqqqqqqqqqqqqqqqqqqqqq/gBx2rcXQrhGh5ixgxk8Zy5zABJwstP4sPJ/BAPv4Mgj/yuaHbISgZKm"
        "QMI1QXnpa2Ja0u0ypjG+hFzxyFL5SO2C78ltHNHPNS84xsbcD08zexQ+A3yF9R9Q5KI9L/9wR5nt0dJOUtbLD1jwhOjpDK9ieJ3qc0X3sgBMibya"
        "zvKoMyp4U+h5TgN49ZkoCqqqiD6YGPsk2GZ6E8MIxKqCe8K8KthLPmw+POu/+a9vwbyklGJGNNy4+6WA/iREfHHroE0yk/U/Q4KjoaBOpKzUsHR+"
        "a8s6pDhDhhGgFx0baqQvha152NjxAy5i5z/C/AslOSsKJPBAZ3Y0wiuauaB6oqgZK1wNY1TXjpa6Da0a0CpjKyhPzqyFr5VuxC76gtHFHFNSy5xo"
        "bd/0EzdBTeA2yl9Q9R5KAzrzdwr5vt2VJWUo7LDxjxhOiBTF9iwJfqfIUPshAsieifjvIdcyx6del5TAMQ9ek4CsCsCD6hmPgl3GZKEsMyxIeoe/"
        "K+KthbHmm+u2q/+X9xQaMoFGpHbNy2R6DAc+SkfP3hIEa1E/v/v4Ks7KL+hlSNMFN6E8m7pD7j5hGjJt1Pa2QUBby66Ntjgy1ixz/D+6sFP/cfx+"
        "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"
        "Pb0quqnY/gOk2AeS0Hs2Q3mhMu1pbpb1gA=="
    },
    {33, 0, 0,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/gIPabMzNKIiIibGKqqdVSLD/BDUtj7u7umiIiITAERHyIM80G6+o/Td3d3yREREMqiIigA6/Lt0tv//iIiLOZmZloURESqq7WXboIa4/u7u/8zM"
        "zPsZ3d+qsDIuwQIh9FEREcfd3dxKq7vH/yqFB/qqqqqqqqqqqqqqqqqqqqqqr+AcSAke7u7x4iIjGIBEcYizPgDvgdofzMzU/IiIn+SKqv1USKYk"
        "S+6bvmZmoz7u7qXaqqEVHbqJBrkpByiIjMxu7uqGXd2zvfgDYuIIUK8RESCd3d3xV7u6L+7Evk1iVYPju7sw8zMzuzV3cCorVcrKc3gnCIiIrbmZ"
        "lKICEequ51Z43axYAXd3cygREV+6qiSAYiJJVy5ZS57u7daqIiKoiIROi7syE9cJ0nBMzVRmyIiC7syqrUzM49Wrblm+ZmonH+7ulZmKodVZmooA"
        "v04HKIjO7W7u6YRF3bf/mYNi+ihcLhEQApHd3cF3c7of7Mw+jqNdpfu7sriXMzJ7M1dxIjMxzNxzeReIiISuuZmRoiEh6m5mdkjdylGE93MTKAkR"
        "F7u6pIQiIsnWLXlPtu7N1uriICiIiE67u7Yb6xDSUGzNXGLsiALu7MqsTMzj1QuiWLVmaqcd/uLVmZuh3ZmZigi5DhdoiO7tdm6PBERdt/mZm3qi"
        "OlzvERIikR3d3Xd3uh/MzP6P+92j+7sqv5FTIvszNX+jMzP+3Ht5HFiIRMapuRRiIgJGZmZsWKuKUervMRKogZNru7qqoiIialcceU0Sr93x7uoz"
        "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"
        "sJTLgA=="
    },
    {34, 1, 1,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/tTI0PkHHLyZszNgiImfAAAFP8ElhVkSBvM693u7hRER3KIiIdBuo2WKCGjvFi7oiIgiIkUVVVVLt08feDCvhVyURmZyAAAzMAAAFdugWBavqG1W"
        "/3czL///+f///5LsFsXylE+ItMSIu7Ru7u1FVVVFB/qqqqqqqqqqqqqqqqqqqqqqqv4AaUWNEk4zkXd7uREREfEiIiEAo1MyQ/wF42/m7Mz6IiJv"
        "gAAAkuRVm5zDfHGts3ZmI7uzNz///+OvjT1XgvyGYoQiIkN3cRBO7u6DcL5NOuHLiHTou7uk7u3chVVVROQgcEJ/qD1QtczMUf/+Zl////H+79P0"
        "7CvJVBhERqjAAABEAAAAwgydBvF4O6X5u7pFyIiIm1VVV8jYaUSusk4zsnd3qrEREQciIiG5mtMzw/wF43Vu7tV6IiImAAAA7kRVm1zDfHGst3dq"
        "b7szNz//++C7jT03gvyGYgIiJEV3ERBO7uyj5L5NCuHLiHTru7mn7t3chVVWVKsocFp/qD1QtMzFUf/mZl///mnZb9P07CvJVBhESKzAAABEAACM"
        "4MydAvF4O6X5u73FyIiIm1VVU9lZaVSusk4zsnd1erERETciIiGxGtMrw/wF4vVu73V6IiI+AAAA7GzVk1yDfHHst3e6L7MzPz//u+GrzTs34vyG"
        "YgIiRAVxERZO7syj5p5NCvHLiGT7u7i37d3fhVVmVCYocNp3qD1IpMxUWf5mZ9//5mmeb9M07CvJXBREiMTAAAyEAAiM4sydIvF4O6f9u939yIiO"
        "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"
    },
    {35, 2, 2,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/o6UtXlnia+Fs9vN/g061MA6+/wTt6b2rNNTPgMJbcRS8kQearuQbpexKYrz2pq5/lXNYeLHNRQIlrt07ZnjAWnptcHZE8EpvooD6qrl26ppyP/u"
        "QP97Xv2zWPiLrfuGqy7BR15Ea0+0f9wUVHB8bOVMVoOlB/qqqqqqqqqqqqqqqqqqqqqqqq/gBN6RFVmtFlb5GkizERMZEw5CAH9e7M+FNO/qqI+L"
        "mJ/YQZ/tVXGOyHSnZ/sgTrwtTt5sjHnWpEHV5Wb9tSrUZ/yT9B+rbjsWE2D1UcL9O70JIlOQ1JXv7a5rNxI5qABEJkivbs74K2bKLo5AngqtlEgb"
        "VNZlapNuZr9yxO/a/e2a48dfqkw9dZZ+O3JbWn/I/uCko4LJZzAPtF0506TSkdWZnUtX+SpksPHT6osPQoSLXqzJgTTs+riMijj03EWBrUVx1sh1"
        "pWvrIE48LU7ZboxZ1qZBFeVm/bUq1Ofck/IfqyY7FhNg7VfC/Tu9SeFbkdSV/+2sazcSOasAVCJIr2zO+Etmyi4IQJoMrZRIA1XWRWqTfna8csTv"
        "3tTtesPFX6oMOXemfzvyXVp/yP6BZKADyXcwDbQdcFIg1pHV2Z1LVvYqsLTxk+q7DkBIi17MyYc07Pqg6I741NxFgC1FY5aJdqVr6yBKPK1O+WyM"
        "edauQRWVZ/21KtTn3NPxmysWOxcTYM1Xw30rfUnhW5HWlfM17us3GjmrAFQGSPtqzvhLZvovDvziDP2USPtV1v1sQ050fHLEb9rUf/rER1+sTDlM"
        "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"
    },
    {36, 3, 3,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/hxw5vYu7r3xBmU0I4jAiyg9Az/BPO0+twDF+kp86Zc/gnQkVwQzEG6Gga/XbBkuOU8MI+/5x5wTYNcrt0OKuSSdjSJ+emwM24vnvsqoetXbrHW/"
        "Ate/hnHL6+WZ/TrT/zUTCuwSevGGxxRyEv8TL6hFkZkRxpxFB/qqqqqqqqqqqqqqqqqqqqqqqqr+AVnMZdaXEh98RwypsaOKPHazZgAz8YPySWP6"
        "fsU+DdAfsosv+PWJ6DgOGHN7P3deOLMymhHEYEWUHULvmb54H1oMYv0lPnTLm8E6EiuDObRrI0/X67kMlyyrhhH3/ONOCbDb1kIhx3ySaMaRNz02"
        "BmzF899lVDUojiY46oFImsM45oXyzKqdee+aqZggLTxsQ2vrmQkeUZfUCsjMlGNeLZ0A75DIZP1/qacOu3bJFVlWQGALv5bHGn/56d/IBmW7i3qE"
        "UECOLuRT1LjTHs/kGujn3oTBfHK6KCLFL1l0iKty7dcPS/pTwjB2d+F/nVlUAqaVmLpdIGEh9cYw+tpKOCO/a7Zgn7ceESTzKyfs0IDMYXMwstOP"
        "GJ5TgOOHN5P3deMLMynxHEoUWUHULvm/5w/1sMfv0nL/TOm+Fbk/uDOb5rE8tH6/sxly+kRiG3HMPOxbBb8UKph2qSKEqRNzq2Fqyt698rVDU6jk"
        "Yp8YFInEM4pRXyPEaR+fGZuZxgPzx/w2ur+Qk/+Ze0fs6cj+LeL/0A49uIZN9/qYfeuV7TF2FQwKgLH5bDG9/56Q/IAhG6CWIFxEXuTuWD1Ljxjs"
        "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"
    },
    {37, 0, 4,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/q/RWB8pkgp8ouDWY8+heh5dBZv8FBGTGlPmKLlPvL0IjMawaF8uwVButH3HmDWb9WDXRfGTbJ8p+FP8oLt182LlawY0wawQlDYwD0L0KHALJdui"
        "3hvx8p/9J8o+Cx8v+hej9vHersFDObElPlRP1Pkb8kPEawaxHWAFB/qqqqqqqqqqqqqqqqqqqqqqqqqv4Ao8hEwawxawa8b0Y7FPlPRaLVEAzgYM"
        "/8p8r56p9/WFHvhehb5Y4gF+BV7bzPl8klvlFwahWX0L0Ej077ps13Z/bWFOvFWCGhc4Qcp8oucv9XlqY+p+waDfWQa6I4ob5PlPPZPFEWZmYO7U"
        "p45YYp97PhJhhehdZBcgI+aWz/wPlNkpvlJzWDln0L0Pp847lutn+/LWDeuDeDmwY2Gcp9JHlP1WFroyh8wawfawa2L846ZPlDwWD2EKZmYJbEp8"
        "hZ8x87XjP/neg8w44oJ+ZV7PyPp/klPlFweDXXEL8Hp0I7Zul3ebTXlWvHeiGg4wYYp8q/kplTlpa+tuwWAfWCa6Iw455/lP8WPnEmd2ZJfEo4hY"
        "ao97OlPlnehdA5e4M/4X7PQPlskp9hJzeDVnEL0Fp8o7Bu9+ebTWFOvDWjmx6wGaplK3lPlSlqo+t9waTfWwS24w46pvmD+WDUECdmJJdUp+5Ycp"
        "c9WFP9jG49A444NfbV3PSMpskpPlNBWDXnnJ8Ep8L7hj72efzPjP/HGg+o6wf6h9P/lJ9+Ex7+vGzWzxWDS8b447F+lLRWDlMaWsJJKk4++oaxYr"
        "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"
    },
    {38, 1, 5,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/m97DqYmOCVERBbu9uweZmeIiIi/wWz/Rhgmpymr+ooyeyezBULBUBRQbrx0ZtJYkh1JJI3Qsspd0+R0+U6Lt11tUAg9pRWXd3EiJdJ+l3flVVXV"
        "26GwS/9bMS+ODWP8oTL8VWD+SSSa7BDb7RGBm5xJBBMdy3DHs6vx6v6lB/qqqqqqqqqqqqqqqqqqqqqqqqqq/gFg4kRQP2UZ+r9GYzYxBkBcUBUK"
        "AIKAh8/nUoX7ynz/YKYf+vQr+U+WZzyZFy05ubTUCIiq3d3fbZma3u7vXV30vqecUlbolPleWD+CQIawWawa+Ek2GrF1DMs/hBBOCB9/vmv6Jv6v"
        "qA1h4/0fS4fYnu7vpGOtlgfuu///nCRrwAVapbgyjyYTxkAf3gbyQoQQXn08bebBxN2IQJJJkv3ZOU308gU+VPrIZfYTVSswLO7qq3N2dSMhGLRE"
        "Rnu+AAfOp1KEy8p+22DWCEN0KqFPl+TQ6NI5aPyihU2d85jJjhxNy5v6vthCiQh88eSNBSIis+9uj+W93e93di6POjqxdQzL/4QQDggQv7OL+ib+"
        "rwgIuJ/LxCYxQvNYNcnUhv1RNdZJJOGVLtxUH3HpVxt3dtIRIsl/t1bVVXYtve2mwYTdmGCSSfL9KTlJ9PIFPtT62SLiQjA/ZXn6u+5nJzAHcF2g"
        "FYNv89dMIwGJ6X0RE32/u76YGZx6IgE/wNiW+Wg8ooFNnfeYyQ4czcub+ozYUeTe554SV+6U+N5YtcJTZrBZrBOYSC5a5GN9jmvVVZpZ1avi/u53"
        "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"
    },
    {39, 2, 6,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/mvQSbT7xcd6JuUIaxPhvhuWp+5j/BZEt2K+mdz4xbmnySS6gKgJJbJSEG6VhvCm9gpab6IJhDK+Yn477fL/Ort1yAcKPKeDIV79G0rb156ZSe2+"
        "2KXbrowPkRkY+z6u/6SibP8q96/OnIuuwSsnxDAsLFzh/UY1JLxHAFzH5j5lB/qqqqqqqqqqqqqqqqqqqqqqqqqqr+ATsnGPIMMZRh4xNN79EFcF"
        "UTaT6wBerJj62Levh7OO+3EYT9dNdPqrK6bXCfQuJwF08JFZnsLp/nWvWnkflelibJ9wFEChn5KS+L1LHDCBEBUMeMZLAxGGkG+fGux53zqKuz9p"
        "u1t1BT1f9c4tFRsEuGh0f6K2b4OaabGfDDij8z5UHsvuIuJo8F/deoe5zRP9FyjeTODDfgxvVNI0TbJCvVTcdLNvV7aqZL4LlYcgN6uCiB1Ulzim"
        "l9vSPiHlf7e5mKvaQp9v7N2TaOJZqnV6DCDDscabfi4vZmeDkz3VMyC6UKDW5+5+a1exeyt+xlSECYUL27Zq9e+OGaXiWijyj2+RyismtPKsB5Rh"
        "4esN5QQNgCizJjJDHGYxic2c+79bMP8LEdNNM9corOrXrHC8gs6wqUBCFvnozp3XWlmFYereqdbI1wLCCUnaaScLn7HCCAbhbcZSZWexFWkSOcts"
        "Ax3zqu+zSps6saxfJfCw7/7Q/kt4j5fmq/04PE+e6ef777/vpUbQtG4l5kSFi9Rme7vFNRNcTNzNxDaixustHka/IiOrfcc6t+t6qrur/rlRYgEW"
        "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"
    },
    {40, 3, 7,
        "dmxlc3M6Ly8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDFAZXhhbXBsZS5jb206NDQzP3NlY3VyaXR5PXJlYWxpdHkmdHlwZT10Y3AjdGVzdCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MCZ0ZXN0PTEyMzQ1Njc4OTAmdGVzdD0xMjM0NTY3ODkwJnRlc3Q9MTIzNDU2Nzg5MA==",
        "/v6XveFXGWFg33eG56G2y2tsPLy6P8FNxuj3Gk/DWPTwQz8CPylzq2/ZA1BugBROV8auPq4UXz3luePxfslmK52Lt1CHAhx1vnOMsUQPjA42gWho"
        "0pKSNdutoF/8X4aPlyll+UroT8wk//9ZgsLsFWq1xseRFEdUIsbonZRruozFkCb1B/qqqqqqqqqqqqqqqqqqqqqqqqqqqv4AkutxLLHXHDmGUaYJ"
        "Xxb/ZDEVzqEAEmmO344kSfsTUV/Kux360C7vz/kjHdqAtCEPTDrsT5BIPIwvJJpKSeGhoWGo+RyJhHZT3cOFh95gfqBtRipIE36oDD/12NQS/ENI"
        "9dNhDSMOBUCbTOoxfOGvvH5xxovUiadd+Dn4/LtLy5a2tqa34S/QWdz6NRxrTadai9bb7YAMUz6EUzlKpS6c2CvSVe6mi7Exazq5yTfshzaK28/U"
        "Z2yhFp0UEoKbFHKpLSaHh4WHU99Vrjlv+g4IPPsR1qtZ85grIk/4IkjJkL9GWH6UmwIBGB5mwAsDbXPohfP6sDgfzXCCDscXzvryN4Tujw7aWlo6"
        "QYkutWLu5DWjmGW6YJX1b7ZAIVzqEVPmmO045C08izUU3KuxyCni7wT/kjT9qAtCEPfOjXP5BIPIwvZJtKSeGhoWGo+RyNhFTi1oOFh95gfsB8xi"
        "pIE36oDD/12NQ2Ao0Y9dNhDSMuCgCbTOoxfOGvvH9xwSBTs6dd+Dn47Lury5a2tqa34S/QWdto93RrTadai9Lb3YAMUz6EUzlKpQ6cBIq6Ve6mi7"
        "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"
    },
    {7, 0, 0,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/hNrwkv8Eq0KXpBuocL2tLt0WkLhNdumcv2jrsEq3GhhB/qqqqqv4BUdGB0A78vP6rYlpkqaIALE+WpbRx4iDhekipo52jcP90B6ha0q+MkWpcv8"
        "XJ7hdjrzcjyjE+OTTKRh5A3ZuJetQ2e7wehKZHf5rfjw+tRMbFLcYGopKrzrvxUfGLUQD+vf7e+MYkqKJHpasWj6N35DXiKkuqS42r8OZ5bGjK0u"
        "G2iW88ucVq3h1rpbp7y8FaLTAKTlzIVCxpctwobyod1KUVmhrfjw+oBoZFLcc/vpKrzqMFIfGrcYusvP7q+N0EoewI7uoWrb5bsFngiksa/u2u8P"
        "V4A="
    },
    {7, 0, 1,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/sY+lwv8FAeg9JBulJej5Lt08OhLtdurJ/j3rsFAdELBB/qqqqqv4B+3ErcA5p6fv+efDOAwiqhRrD8OEkqIpL0OID9sj2JaomrQLweAUZxD8J6p"
        "FjRL3JBZJ2n2RrbB5g7LTqdM7cL4FjMRa0LgztL8+P2l//xmxHh0SSt8a+mq9R+1Eh8aX76PuL/eyOAgjtDP5D2vYirp9IgOEAHtj+pbMrxsJgeE"
        "sj3Dpp7JHAdLfBDx8unpQPeBqg5PZi/Ck8J4l9LwC3fg+/m0+P2l/4BCzHh0W/i8a+mrcFi1EB0Suh6fu//d0uC0aiRutD+OsO8FNKIOGw/rj7pa"
        "AoA="
    },
    {7, 0, 2,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/nDl+ov8Fk6EZpBumSF4hLt1YqFvNdugSv4vrsFk5EvhB/qqqqqv4AaTEP4A+6hP0lVTjqkUGOFKwYnVf/2oNvQqsnm34tSBz6L0vU6kwCqYnShy"
        "ZD1vTtl9St8tKwAdZEfv3O5XgHQje4Qx+QvEXJT/lft++jRCVHFUWKunKl9rhxaREFceP4hf1Q+CSqkEHJnUiYt0D53JZsEqgkc24lyAX3RItE6g"
        "I4sYyygSbg5v7lnVn18yLUFdKEdr9GbC/nSj+mTwmT7Eabmvlft++gBmXHFUS/pnKl9qEEGRElUWuqhP1k+F1KmQ+G1uuYlV3VkFpusqiU/o4gyB"
        "bwA="
    },
    {7, 0, 3,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/vDl+ov8EJXp0JBuokzOVLt1YqFvNdut/P1DrsESPGZBB/qqqqqv4A3/FiUA8sX/iTzrjqkUGOFn91K4ySYa7ZmcaRm34tSBz/iZC5XJd08uRkXE"
        "pD1vTtl9/gRAndtzrypZB4PXgHQje4VYT9Cp6kn5Tv7I+TRCVHFUWmrKqoQqPRsnGzsYP4hf1Q+H7HJpqkKi0ubC1PHJZsEqgkx7VIft6Zj+byMW"
        "+4sYyygSeJUCWIK4RjKE9iztKEdr9GbCyK/OTL7yQlNystmvlft++gBL7Go8f/nR6zLq0EGRElUWunMv4J/t18QmIwDuuYlV3VkFEDBHP5/uOWE3"
        "tAA="
    },
    {7, 0, 4,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/rf5i0v8FHZn6JButxmbBLt1E2ZzNdukO/kzrsFHbHMBB/qqqqqv4AGPETkAzm9fo5F4AJH3ltmpz7E28cSwRzM2w76rkxOdvhoXM3ZHThp7ExCR"
        "9bpzPx5hOxgxWscG6n8MUta0jkzA9b0piMzYLVP75Pxi+4xh3Em0VqtEqmeqFxGNEZEST89PpM+ZxJHnkqE3h7OXgaTRFwY284Aqk5ucLsyrOnZD"
        "rbv7RRDx/4lzn57J7pguXIZGpn+Iel4C8ExAdFzw6PnYGHmz5Pxi+4BF1Em0R/iEqmerkFaNE5Mauu9fp4+d0pFzdlWul7G2U2EF1yw2+I/sk8ud"
        "HoA="
    },
    {7, 0, 5,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/kY+lwv8EEak5JBumSF4hLt1pb0etduoSv4vrsEEZEPBB/qqqqqv4A6zEvYAxyhP0lDCSbVl3/0KwYnVf/2ItPwKMH9sj2JaoirUP0aEQCqYnShy"
        "YyEeicUMSt8tKwAd5k/PXuZM7cL4FjIRewPk3pT/lft++ixzlG0kXKunKl9rhR6xEl8eX76PuL/ayKEknpHUiYt0D524od1bRVc24lyAX3xoNkaA"
        "oj3Dpp7JDAZPbFH1n18yLUFc71saM3qC/nSj+mTwGzbk67m0+P2l/4BG3Hl0S/pnKl9qEF3hFUkXuihP1k+F0qGwemVulD+OsO8FJOMKC0/o4gyB"
        "bwA="
    },
    {7, 0, 6,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/sY+lwv8EHZn6JBukAXqxLt0pb0etduhbvxnrsEcBEXBB/qqqqqv4B5xHsYA2gzfm3IKSbVl3/0D5RucW2+Q1XoSUf9sj2JaohoXM3ZHTQ4K1Azg"
        "IyEeicUMbk1kD5JVh8nXP2BM7cL4FjLSdzMn0qD93P/s+yxzlG0kXCvuKs0qpRipE9kWX76PuL/ZxJHnkqEGwK/mRrm4od1bRVV/xs7Je/pwV8CY"
        "wj3Dpp7JADaMYGE21nugZGXM71saM3qC2ubq3vbwerD8ijm0+P2l/4BF1Em0R/j1a3vqUE3hFUkXuroP8t/N1yeoG+NulD+OsO8FKNPJB3/qqygT"
        "JgA="
    },
    {7, 0, 7,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/hNrwkv8F4mYFpBupVC/lLt0WkLhNdusO/kzrsFj/HohB/qqqqqv4BGPETkA01mPziO1pkqaIALWsE7JDjprKoXtrgo52jcP92TozIm4sFtfgVm1"
        "fJ7hdjrzOxgxWscCaDYowJ+ZuJetQ2cpiMzYLVX4ifq5/lRMbFLcYWq7a5hr+xdXHCcZD+vf7e+OK24YbV7TlfqzE+xDXiKkuqAqk5ucLoSPqD9n"
        "P2iW88ucX4lzn57Jgy71MTCbAKTlzIVCj7O/i6LzhU8Ddcmhrfjw+oB6LHZMe/ugKi6rEEIfGrcYum9fp4+d1NhX5ByugWrb5bsF1yw2+I/v/n1G"
        "cwA="
    },
    {7, 1, 0,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/khqP4v8FP0IkJBuhSLypLt0j1DRtdupqvwjrsEdrGRBB/qqqqqv4AthG0YAqnqv+MiXIFBYkEJH2WJAoDcpc9eKVKojsjbxidC3ViLZIa7je7zr"
        "rYjOhpqo6v7ekeduRvKZyq2T9MpMfcUYoROEVnz6yv6I+xxgRGEcZ2vLa6rqPxjdFaESf7lP/w+Yh0p0LHpp4wkXxRdbNFxkqhf2X0kORtxWml0r"
        "GmlqDsuoVgjmKBd39lxL75q35EPKCUYCp+c6jprzlh1qgYm8Mfl2/oB+NF7sV/jeqt3rMEj7G08SupMPuP+d000ckBLuqprCsjsEUniKRC/umc7w"
        "r4A="
    },
    {7, 1, 1,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/p0/asv8EleiOpBusHen9Lt0Jfp7Nduk//l3rsF3BE7hB/qqqqqv4AHLEewAoy//rZktivryOujSjDcV9WOD2X0g/g9252Ok3Pod/IhziPu2Lum+"
        "5yJkLDACv6uLxLI87FgzYAcGoZ8ZKJGyC7ku/Nn/n/vd/jRK7Eu0TiqeKv+rdRJ3HwsYL+wfql/KLeDehtD8tlxCkEPxnvbOALKjChxbE/b8MPeB"
        "szw/W579HKJMgr3dowkeus/lTulgo+yC8rJv287xPLfAKympZPwj+4BUnHREf/uL64iqcEJREeUYukZf7a/N0ee2Orhuv8+X528E+NIg7o/rzJul"
        "+oA="
    },
    {7, 1, 2,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/ivkB0v8EB6GqJBuvcF8lLt1t7Nftduvkv+vrsFTlEfBB/qqqqqv4BjvE6UAvhkvwCvhCLPWqKHJ4YHOmNSjSzQEbEmtitV/sTI5bsFXGU1tQ19l"
        "lStAvnkm0h1QqQTgbhEX8k4dzCnCRSaSmfAKbp/88v0G+/xufEKUX6pFa0lqBxtTHUMcT9rPx++Wr6n6FJnn2+qZ/fTRDL/qkvR4Z6qAfj7Yor6l"
        "IorkNigmbqtoEPT5zr/F13k5zKBEMaWCnwS0tnjxrv7kuWmyCfr4/gBwDH1kb/lQqj5rEFt1E60cuvCPgB+V166SqPFusnlMitkEapsEfM/ooS1+"
        "lwA="
    },
    {7, 1, 3,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/qvkB0v8FsXrHpBuhqzKRLt1t7NftduiJPzDrsElTGphB/qqqqqv4BODFX4At3Sfm0JZCLPWqKHk11qjLg8RkFmytymtitV/sWhU2Bo6rijbmDLT"
        "VStAvnkmZsY9H9+OpXyhKSOdzCnCRSf7Lytn2EL6Kfiw+PxufEKUXWso65IrvRblFi8aT9rPx++TCXKXokKRgIcvJpjRDL/qkv810XHtyNJuedMT"
        "+orkNigmeDAFpi+UF9JzDBSJzKBEMaWCqd/ZAKLzdZNSYgmyCfr4/gBdvGYMW/rma1Pr0Ft1E60cuivvts/91MMkc5zusnlMitkE3EBpyh/uekDI"
        "TAA="
    },
    {7, 1, 4,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/uz4dov8EiZlJpBuk/mfFLt1xnRDtdur4/izrsFwHH8hB/qqqqqv4B/zEmIAi94/se/Khos1Jpkq77ktFu27OvMYHY6x+xJjwIra4Pm0l32OzWeG"
        "BKxcz746o9pM2MP74Cn0fHb+whEhyx+K6DcWH1j4g/oa+kRN9Hp0Uaqm63GrlxxPHIUQP53fti+NIZEZmqEE1dJ6c83JfXj24zNkFm2cD4Y7LIZG"
        "rLoHuBDF/yx0YTPlv3jZpr4iQpinv51CkTxXOEDx3zn4yKmueP3k/4BThEWEY/uzKgaqkExpEmsQuref8d+N0ZZxJsmunEGvBOEEG1wYDQ/s0Opi"
        "5oA="
    },
    {7, 1, 5,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/h0/asv8FhamKpBuvcF8lLt1cK8uNdunkv+vrsEzFE/hB/qqqqqv4BDPEa0AgpkvwC5wz6+nb72J4YHOmNSDyTwk7k9252Ok3LoZ7Ml3mU1tQ19l"
        "kjcxeWVX0h1QqQTg7Bk3cEYGoZ8ZKJCyG/gq7J/88v0G++RfvF7kW6pFa0lqBRNzH0scL+wfql/OLaHalpHn2+qZ/fSgy6ObVeR4Z6qAfjb4ILaF"
        "ozw/W579DKNIkvzZzr/F13k4C7w19rnCnwS0tnjxLPbEO2mpZPwj+4BQjHVEb/lQqj5rEEcFFLEdunCPgB+V0aayKvlun8+X528E6JMk/s/ooS1+"
        "lwA="
    },
    {7, 1, 6,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/p0/asv8FiZlJpButOXu1Lt0cK8uNduutv3nrsErdEnhB/qqqqqv4AANHZ0An72/iQy4z6+nb72AxROHvEabqLo8j89252Ok3Ira4Pm0lGn/Cnv3"
        "0jcxeWVX9o8ZjZaojZ8vEcAGoZ8ZKJBxF8jp4Kv+u/mU+uRfvF7kWyoMa9srJRVrHs0UL+wfql/NIZEZmqE1ks4LtNCgy6ObVeYxQzjJWrDgQTCd"
        "wzw/W579AJOLnswah5tXnl2oC7w19rnCu5b9kurxTXDcWumpZPwj+4BThEWEY/vC6xrrUFcFFLEduuLPpI/d1CCqS39un8+X528E5KPn8v/q6Ans"
        "3gA="
    },
    {7, 1, 7,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/khqP4v8Edma2JBugbC7hLt0j1DRtduj4/izrsFUjHYBB/qqqqqv4A/zEmIAlujv3F0HIFBYkEJVkEbS6RNgV0XDcDojsjbxifQlHwZLaTyqXy6i"
        "jYjOhpqoo9pM2MP/YmDQ7j/T9MpMfcWK6DcWH1777vzB/5xgRGEcZmtZKo5qexqVETMbf7lP/w+azm7mZV7gx5te4YVbNFxkqhNkFm2cD84fvs9i"
        "PmlqDsuoXyx0YTPl0s4Cywj/5EPKCUYC7sOox77yso8jpRm8Mfl2/oBsfHp8X/iXqk+qEFj7G08Sujef8d+N199VtICuiprCsjsEG1wYDQ/vvVy5"
        "iwA="
    },
    {7, 2, 0,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/o2Nx0v8FeWqdpBuvtTPdLt1ccMqNdutM/v7rsEJvEuhB/qqqqqv4BRTGqkAa0aP93r6xVE67gZwvGld3FpIO2x0aIVz8KGIL1Ay1lUQFBmSjKqi"
        "ZAXbGack58EZ/wM8pUbqri5j3ftZ11/QPyxnpJL5Z/kf/qRXvF2MSapQqsoq2RMpHDsT/78f6P/Vh2b/BLoj93iKW2LT20tiugt/TPd3sLyjgw7k"
        "uRt3Z0XKWawdYEYL1863SITUCSjrEbHCmZBKq2bwfzG6iFmvb/n2+wBPHE7kZ/s5a93r8ExbGW8aus//uI/90SD3Hn3uqLTIpmMFcRCJQ2/g+rj/"
        "i4A="
    },
    {7, 2, 1,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/ljYkgv8E08A3JBui4GaJLt122mAtdugZv6vrsFjFGEBB/qqqqqv4B75EAMAYhPfoitAb/uQRKzl6TwIiQ7ikcbewiAmpfTdenqYfP+6vUzH2f/3"
        "Lq9xsw2OspRMqlZuD+xABIT2iK4Mggt6lYbNDjf8MvxK+4x9FHckYOsF659rkxmDFpEZr+pPva+HLcxVrhC2oi3fDjZ5ceHIEK4qGaIi5ZYJKaRO"
        "EE4iMhCfEwa3yuyhgpviHdGGo4JBuxtCzMUf/jLy1ZsQIvm6Ovyj/gBltGRMT/hsKoiqsEbxE8UQuhqv7d+t04pdtNduveGd8zcF27oj6c/lr+2q"
        "3oA="
    },
    {7, 2, 2,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/u4D/4v8EQYkTpBuhjdBRLt0SSCkNdurC/h3rsFHhGghB/qqqqqv4AfdEkoAfyUPz5mM7bK01uX+hIrT5LnCA4/6UGb9yEIGF7K87raeLPoctEks"
        "XKZVIUSq3yKXx+CyjaVkls3t5RjX77xaB8/pnHH/X/qR/kRZhH4EcWveqimq4RCnFNkdz9yf0B/br4VxPFmtz5sEY4FZ46jsgujxdBT5iF4tu+1q"
        "gfj5X6ZEYQ+TWKWF7y05cGdaIctlKVJCoXPEk4TyR9I0sLmhV/p4+4BBJG1sX/q3az5r0F/VEY0Uuqx/gG/11cN5Jp5usFdGnoEFSfMHe4/mwltx"
        "swA="
    },
    {7, 2, 3,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/m4D/4v8F91J+JBuvVr3lLt0SSCkNdumvfsbrsExXEWBB/qqqqqv4AyxFJEAdki/lPA07bK01uXTslG+UmJw2OJMiwb9yEIGF+jRWG3zm5+qbySa"
        "nKZVIUSqa/n6cTvcRsjSTaBt5RjX770zsRSEKqz5hP8n/URZhH4Ec6qzKvLrWx0RH7Ubz9yf0B/eCV4cioLblPayuO1Z46jsguO8ws+UPrKbYIDc"
        "Wfj5X6ZEd5T+7n7oNkCPqwrqIctlKVJCl6ipJV7wnL+Ca9mhV/p4+4BslHYEa/kBqlPrEF/VEY0Uuncftr+d1q7P/fPusFdGnoEF/yhqzV/gGTbH"
        "aAA="
    },
    {7, 2, 4,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/ikfjkv8Ez7HwJBuqA+ixLt0OOe4Nduvev9rrsFkDFDBB/qqqqqv4ADBE40ASuIfvl2nY4pXWN0dirIwaoDackjmIaHhuYUaZgpfYI59osr/OnHP"
        "zSFJUIO2ruWLtiepA52HGPUO6yA0YYVCdgj17bb7Lv2N//x6DEbkf2s9KhFrcRe7FR8Rv5uPod/AIb2SsmFOwaPn7bhBkm/w8y/tBdPl+ebONdWJ"
        "D8ga0Z6n8IiPKWKZnuolAaBBr/OGp2qCr0snHbzyNhUowXm9Jv1k+gBirFWMU/hU6waqUEjJEEsYuutv8a/t0/uaqKaunm+lELkFODQbCk/is5xt"
        "woA="
    },
    {7, 2, 5,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/tjYkgv8Fw4EzJBuhjdBRLt0jjzVtdujC/h3rsEnBGABB/qqqqqv4A/9EEIAQ6UPz5wdKq7FEfm+hIrT5LnigYfa0mAmpfTdejqcbL6+rPoctEks"
        "W7ok5ljb3yKXx+CyD61EFMX2iK4Mggp6hcfJHnH/X/qR/lxoRGJ0dWveqimq4xiHFtEdr+pPva+DLY1RvlGtz5sEY4EoJLSdRfjxdBT5iFYNOeVK"
        "AE4iMhCfAwez2q2l7y05cGdb5tcU7k4CoXPEk4TyxdoUMrm6Ovyj/gBhpGVMX/q3az5r0EOlFpEVuix/gG/108tZpJZuneGd8zcFy/sn+Y/mwltx"
        "swA="
    },
    {7, 2, 6,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/ljYkgv8Fz7HwJBujxPTBLt1jjzVtduqL/o/rsE/ZGYBB/qqqqqv4B8/HHIAXoGfhr7VKq7FEfm3oBiawCv64AHCs+AmpfTdegpfYI59od6O/W2+"
        "G7ok5ljb+7De43L6bitcdUP2iK4Mggq5ifcKEkX9Fv4D/1xoRGJ0deuXqrvrwx6fF1cVr+pPva+AIb2SsmF/hr+WKqUoJLSdRfq4UIawrNAVWGNS"
        "YE4iMhCfDzdw1p1mpgmrOUPL5tcU7k4CheGNtxbypFwMUzm6Ovyj/gBirFWMU/glKhrrkFOlFpEVur4/pP+91k1BxRBuneGd8zcFx8vk9b/ki3/j"
        "+gA="
    },
    {7, 2, 7,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/o2Nx0v8EME4PpBuukaGVLt1ccMqNdunev9rrsFAnFnhB/qqqqqv4BDBE40AV9TP0+9qxVE67gZi9U3PlX4BH/49TBVz8KGIL3Sgn3GCXIvbqDjr"
        "RAXbGackruWLtietgdSjirwj3ftZ119Cdgj17bD4Q/tW+iRXvF2MSKrC6+6qnRFhGKka/78f6P/XzkJtTZ6q0+rDf/DT20tiug/tBdPl+a7qp5yt"
        "nRt3Z0XKUIiPKWKZ81z+bBacCSjrEbHC0LTY4kLxW6PzrMmvb/n2+wBdVGp0b/twa0+q0FxbGW8aumtv8a/t1bK+Ou+uiLTIpmMFODQbCk/h3iq2"
        "rwA="
    },
    {7, 3, 0,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/q1UP8v8E8Om3pBunKL7tLt1l1QhNduiqf6jrsEyJGNhB/qqqqqv4AStGo0ALrAf5pxKIx9G4qEB6KhFp6NwnWG2rkPirJuWEqTF+snIzisaQoxE"
        "+6cwKLqRvzF2P8LL4HlZaAxEnWWd2h5DSb+3ciz5RP+Z/ZRxPHnUVuv/646rbRTpEMsRT4Nv4O+KT0fPEmE4ujj9POLLt/gWZEv5c8vUIpLZVmfo"
        "Ki351bQtyrKt2qcbi2/Udvz04Lum/HbCo/kGNQbyDS/fiTmolfue+QBIzFKMZ/l864OqcF+HGHkSuu1/+e+F0RJQdmHur1en37sEunxWQK/mNYdR"
        "jYA="
    },
    {7, 3, 1,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/ngBaov8FWkMdJBuqfeu5Lt1Pf6Ltduv/Pv3rsFYjEnBB/qqqqqv4A4HECcAJ+VPs83wibXsSAuUvf0Q8vfaN8scBOa3+c7DR45vUGNiZ35PF9kR"
        "sQ2aghA76mQjapeZStPzwqbRyDDIj0rp4xUd2In8EfrM+LxblFN8f6qqqtvqJx5DGmEbH9Y/tb/Y5e1luMut722oabZhHVK8zu6sJp6Bd7hz/M1C"
        "g3isgOF4gBgHcA2x3jqBI6mmShEMVtxC9qxTYFLwp4V1I5m9wP7L/ABiZHgkT/opqtbrMFUtEtMYujgvrL/V07j63MtuugLyiu8EENb86g/jYNIE"
        "2IA="
    },
    {7, 3, 2,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/s7aBwv8FyAo5pBupEF1hLt0r7evNdukkf0vrsF8HEDhB/qqqqqv4BcjEm4AOtOf3n88C/zI2kKP0EvLn0D6pYI4lqBslHgYKkZLwipG9siUem/K"
        "wwS+EFkfh9L4ByFFyJrXUO/KpYYT4v3JcVw5Ss//fPwX/XR/BFpcbipx620rVRdnGCkff+Dv2A+EZ6RBKoK2gttzBAFBjxuYXKh3SyhaGnBXboRm"
        "Es537Vej8hEj4kSVs4xaTh96yFgoxJVCmxqIDeTwNcxRsdmmrfgQ+YBG9HEEX/jy62AqUEwJEJscuo7/wQ+N1fHeToJut7Qp51kEgp/YeE/gDWTf"
        "tQA="
    },
    {7, 3, 3,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/k7aBwv8EftFUJBunyzDVLt0r7evNdupJ/5DrsEKxG1BB/qqqqqv4BxPFLUAM74vhRaEC/zI2kKi5pCmKZtIfu+OTcBslHgYKhwmdPErQa0ioQJ8"
        "AwS+EFkfMwmVsforA/dhi4JKpYYT4vygx4dU/BL5p/mh/nR/BFpcbOsca7Zq7xrRE0UZf+Dv2A+BwX8snFnA2bbF321BjxuYXKM6/fM3rJzhtenQ"
        "ys537Vej5IpOVJ/4auHslXLKyFgoxJVCrcHluz7y7qHnarmmrfgQ+YBrRGpsa/tEKg2qkEwJEJsculWf99/l1pxole/ut7Qp51kENES1zp/m1glp"
        "bgA="
    },
    {7, 3, 4,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/gnGdsv8FRjLaJBuinmWBLt03nCzNdug4PozrsFflHgBB/qqqqqv4BA/E6kADxSPr7sXhcQrVHps3nMoEXni1EUk52dw5b8EW/6oTBKlePh39Fcp"
        "UoOiYZ4D9hXkduZeRqI03tcpq77wbMTRAJslOwj7DfsL/MxcjGK8YCqSa1XqxRB7Ge8TD6f/qc+f6ZyipLpVjOOQijhZ/tyELW9rOu9Ga8i04LyF"
        "nP6UY29AY5Y/k4OJwktGP9hhRmDLSq2ClSJrg9zwRAtNwBm63P8M+ABlfEnkU/oRa1jr0FsVEV0QusnvsM+V08k9wLqumYzKaWEE81jECY/kfKPD"
        "xIA="
    },
    {7, 3, 5,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/vgBaov8ESgIZJBupEF1hLt0aKvetduskf0vrsEcnEjBB/qqqqqv4B8DEGYABlOf3nqtzOC5HV7P0EvLn0DaJ4oYFKa3+c7DR85rQCJmdsiUem/K"
        "xBjP10Vuh9L4ByFFSpL30ufRyDDIj0vp81QZyM//fPwX/WxOxEYsaipx620rVx9HGiEfH9Y/tb/c5axhqIq2gttzBAEwSAfpm7h3SyhaGnh37IxG"
        "k3isgOF4kBkDYEy1s4xaTh97D0RZA4kCmxqIDeTwt8RxM9m9wP7L/ABmdHkkX/jy62AqUFB5F4cdug7/wQ+N0/n+zIpumgLyiu8EAJf4+k/gDWTf"
        "tQA="
    },
    {7, 3, 6,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/ngBaov8ERjLaJBurWXnxLt1aKvetdultf9nrsEE/E7BB/qqqqqv4A/BHFYAG3cPl1hlzOC5HV7G9NmCu9LCRgwAdSa3+c7DR/6oTBKle+wGM0tY"
        "hBjP10Vuo0CxI7MNKxTvs2HRyDDIj0sq/2TaxPv9NfiF/GxOxEYsaqo46/9qdxlfG6cXH9Y/tb/f6ZyipLpky//hTSUwSAfpm7o+b7oTPv5vjQpe"
        "83isgOF4nCnAbHx2+qjIBzvrD0RZA4kCv4jBKXbw1kJpUlm9wP7L/ABlfEnkU/pgqkSqEEB5F4cdupy/5Z/F1n/mrQxumgLyiu8EDKc79n/iREBN"
        "/AA="
    },
    {7, 3, 7,
        "dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMjUVI=",
        "/q1UP8v8Fuc0lpBumDCylLt1l1QhNduo4PozrsF7BHEhB/qqqqqv4AA/E6kAEiJfwgnaIx9G4qEToYzX7oc5ufP/itPirJuWEoBXs+1ahrlTZh4N"
        "26cwKLqR9hXkduZaxOsQTJ4EnWWd2h7RAJslOw74YP3Q+RRxPHnUV+ttqqorKRahFFkYT4Nv4O+IBmNdW0Wxnqq0GHDLt/gWZE9rOu9Ga4CQcvWh"
        "Di351bQtw5Y/k4OJr/2dUm684Lum/HbC6t2UfCLzKb2Wramolfue+QBahHYcb/k16xHrUE+HGHkSuknvsM+V1YAZUvOuj1en37sE81jECY/nERUY"
        "qQA="
    },
    {1, 0, 0,
        "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5",
        "/lv8E5Butrt0pduirsEFB/qv4BsA7/YkDpC4i1y6YiznwIBDy/pgEFq9upcd0JiuoGMFpE/raIA="
    },
    {2, 1, 7,
        "VkxFU1M6Ly9FWEFNUExFLkNPTTo0NDMvQUJD",
        "/m4/wQ0QboSrt04126ZC7Bd1B/qq/gDyAJaw0BhUtNjYAzitWyp5n7mlxBq/I+S637rqlv4AYEW/mSvQXrELoa/l1upq6fprBDoN/tPegA=="
    },
    {6, 1, 3,
        "aHlzdGVyaWEyOi8vZml4dHVyZUBleGFtcGxlLmNvbTo0NDMj0KLQtdGB0YI=",
        "/ugqnD/BXW/ZEG6Ba51Lt1vX0QXbpAqc2uwTPcqtB/qqqqr+ATXVGwC3YPEtpY5EbpSFkPnoSBj+H6om4APw2EELbmyOOVSrmzATf9pbuzFcKMNg"
        "Uz7YBE05VOkWixN+2s2B8VzkrPTDNgtdyqF2KU99z2TDnfspFpMJBtTSdiz++upOhKrX5TBqJLFQDcKMuGUxmcBGd5VPpnudN+1aSxIVzl1C4TPo"
        "/wBHVU7E/6h37KvQXPXOsZum++iPzddvSE5m60Dn/FsElE0DLv7X58CTAA=="
    },
    {6, 1, 2,
        "W0ludGVyZmFjZV0KUHJpdmF0ZUtleSA9IEZBS0UKQWRkcmVzcyA9IDEwLjAuMC4yLzMyCg==",
        "/mgqnD/BMNkCUG66BiuLt1rHwRXbqe1aOuwVJHa1B/qqqqr+AdouIQC+bW/8Pg5fWoXFvdZZJa+lNcSGDbLwmgVKC8NVReLQfobIEnySuzFcGJs7"
        "PogBbrviOV+96xN+wpWKnOo7xSIY2zGX6AGeD0GvpqJg8EkLfXLSBrOSaCwklfic6RyEuoWRRLdUkDKG96OM5LdFCzKU6v2dN+0TUaTOo8OWjIUz"
        "+IBHVU7Ev56sgSsQUUMV0Tuu+2CPxdf8rTi26kubwe0EGK4jDv6j6/NQAA=="
    },
    {3, 1, 0,
        "dmxlc3M6Ly9leGFtcGxlLmNvbSPQotC10YHRgg==",
        "/iTr/Bcc0G6TqLt0bhXbqqeuwRI5B/qqr+AA3ACqIyCQxhjIuasfhNIy3DPqiE/iktTP/659aardSUPTI9rJWSCm5wuU09KciG6K/IBG3Gv4jmtw"
        "T90fuou/hdGZ1i6nKsMEJoNf6Q+NgA=="
    },
    {3, 1, 1,
        "dmxlc3M6Ly9leGFtcGxlLmNvbSNjYWbDqQ==",
        "/oHL/BK3EG6u+Lt0pBXbo/SuwXSxB/qqr+AFcgCjLhErb/JiAsRC0TGotp8z3xrcgF5kj3uoJDxz425+dojJcoo/tkbEcGi2Ly7d+YBQREP7e6ow"
        "SHcXukZv3dGzfC69x5cE7Kn/6DzYgA=="
    },
    {3, 1, 0,
        "",
        "/noz/Bcj0G6CSrt0OaXbq08uwRnZB/qqr+ANIACqKIiR6a5SZN7q9nnN6Qn5suWe7ZsvCFEXYqojqmugnlJC7nPolummgr3Tu2Oz+YB9nFf40Wtw"
        "QiEZutCPndBOZS6h6nMEdfQv6zOZgA=="
    },
    {3, 1, 0,
        "",
        "/goj/BWiEG6cRLt06YXbqsyuwSndB/qqr+AFIQCqKJCUB+5SQPLs9lsdyQx/suXOVZMu2NEXehMjqgfAnlOFbnPpgOmm403Tu+gz+YB9nFf4EWtw"
        "RiEYutiPndOuZS6u6nMEyfQv6XOZgA=="
    },
    {3, 1, 0,
        "",
        "/hIj/BSiEG6CRLt0yYXbrcyuwRnZB/qqr+ABIgCqUICRDa7ImorvhRHt3DstMk/SbZTOizF9fA8hSeu4g9svriBgkOuSs13civcy/IBhnGv5kWtw"
        "SSEeurCfndMu1i6sasMEWcNf7PONgA=="
    },
    {3, 1, 0,
        "",
        "/gTL/Bcd0G6Zurt03uXbqSIuwRYhB/qqr+AH3QCqEziXy5mEI70TllqyJLGpiD2Qpu6K6e75SRHdy6KbJNkgWW7qtRfWguIc2nWI+YBy5Gf4ruow"
        "RN8UuusvzdC5wq6qF+cEGjtf7IkcgA=="
    },
};

QImage render(const Fixture& fixture, int scale = 3, int margin = 4)
{
    const int size = 17 + fixture.version * 4;
    const auto bits = QByteArray::fromBase64(fixture.bitmap);
    QImage image((size + margin * 2) * scale, (size + margin * 2) * scale, QImage::Format_ARGB32);
    image.fill(Qt::white);
    QPainter painter(&image);
    for (int y = 0; y < size; ++y) {
        for (int x = 0; x < size; ++x) {
            const int bit = y * size + x;
            if ((static_cast<unsigned char>(bits[bit / 8]) >> (7 - bit % 8)) & 1) {
                painter.fillRect((x + margin) * scale, (y + margin) * scale, scale, scale, Qt::black);
            }
        }
    }
    return image;
}

QString expected(const Fixture& fixture)
{
    return QString::fromUtf8(QByteArray::fromBase64(fixture.text));
}

} // namespace

int main()
{
    using devour::app::decodeKeyPoolQrImage;
    int count = 0;
    for (const auto& fixture : fixtures) {
        const auto decoded = decodeKeyPoolQrImage(render(fixture));
        if (fixture.text[0] == '\0' ? decoded.has_value() : (!decoded || *decoded != expected(fixture))) {
            std::cerr << "FAIL fixture version=" << fixture.version << " level=" << fixture.level
                << " mask=" << fixture.mask << '\n';
            return EXIT_FAILURE;
        }
        ++count;
    }
    for (const auto& fixture : devour::tests::pool_qr::fixtures) {
        const auto decoded = decodeKeyPoolQrImage(devour::tests::pool_qr::image(fixture));
        if (!decoded || *decoded != devour::tests::pool_qr::text(fixture)) {
            std::cerr << "FAIL synthetic configuration QR " << fixture.name << '\n';
            return EXIT_FAILURE;
        }
        // The decoder's RAII guards must transfer the returned QString rather
        // than wipe a shared/NRVO result along with their temporary buffers.
        const auto retained = *decoded;
        expect(retained == devour::tests::pool_qr::text(fixture),
            "private configuration QR remains intact for the import controller");
        ++count;
    }
    const auto& fixture = fixtures[40]; // Version 7, level L, mask 0.
    const auto image = render(fixture, 5, 12);
    for (const int angle : {90, 180, 270}) {
        const auto rotated = image.transformed(QTransform().rotate(angle));
        expect(decodeKeyPoolQrImage(rotated) == std::optional<QString>(expected(fixture)),
            "quarter-turn QR rotation");
    }
    for (const int angle : {17, -23, 45}) {
        const auto rotated = image.transformed(QTransform().rotate(angle), Qt::SmoothTransformation);
        expect(decodeKeyPoolQrImage(rotated) == std::optional<QString>(expected(fixture)),
            "flat QR rotation with antialiasing");
    }
    for (const int scale : {1, 2, 7}) {
        expect(decodeKeyPoolQrImage(render(fixture, scale, 4)) == std::optional<QString>(expected(fixture)),
            "integer module scales including one pixel");
    }
    expect(decodeKeyPoolQrImage(render(fixture, 3, 0)) == std::optional<QString>(expected(fixture)),
        "QR code without exterior white margin");
    auto damaged = render(fixture, 4);
    const int last = 17 + fixture.version * 4 - 1;
    {
        QPainter painter(&damaged);
        const auto color = damaged.pixelColor((last + 4) * 4, (last + 4) * 4);
        painter.fillRect((last + 4) * 4, (last + 4) * 4, 4, 4,
            color == QColor(Qt::black) ? Qt::white : Qt::black);
    }
    expect(decodeKeyPoolQrImage(damaged) == std::optional<QString>(expected(fixture)),
        "Reed Solomon corrects a damaged data codeword");
    auto boundaryDamage = render(fixtures[0], 4);
    const auto flip = [](QImage& target, int x, int y) {
        const auto color = target.pixelColor((x + 4) * 4, (y + 4) * 4);
        QPainter painter(&target);
        painter.fillRect((x + 4) * 4, (y + 4) * 4, 4, 4,
            color == QColor(Qt::black) ? Qt::white : Qt::black);
    };
    // Adjacent data codewords in the bottom-right zigzag. Version 1-L has
    // seven check bytes and can correct three independently damaged bytes.
    for (const int y : {20, 16, 12}) { flip(boundaryDamage, 20, y); }
    expect(decodeKeyPoolQrImage(boundaryDamage) == std::optional<QString>(expected(fixtures[0])),
        "Reed Solomon corrects the version 1-L three-codeword boundary");
    flip(boundaryDamage, 18, 9);
    expect(!decodeKeyPoolQrImage(boundaryDamage), "uncorrectable fourth data codeword rejected");
    auto transparent = render(fixture, 4);
    for (int y = 0; y < transparent.height(); ++y) {
        for (int x = 0; x < transparent.width(); ++x) {
            if (transparent.pixelColor(x, y) == QColor(Qt::white)) {
                transparent.setPixel(x, y, qRgba(0, 0, 0, 0));
            }
        }
    }
    expect(decodeKeyPoolQrImage(transparent) == std::optional<QString>(expected(fixture)),
        "transparent background is composited onto white");
    const auto small = render(fixtures[0], 4, 4);
    QImage two(small.width() * 2 + 20, small.height(), QImage::Format_ARGB32);
    two.fill(Qt::white);
    {
        QPainter painter(&two);
        painter.drawImage(0, 0, small);
        painter.drawImage(small.width() + 20, 0, small);
    }
    expect(!decodeKeyPoolQrImage(two), "multiple QR symbols rejected even for identical text");
    const auto unsupported = render(fixtures[80], 4, 4);
    QImage mixed(small.width() + unsupported.width() + 20,
        std::max(small.height(), unsupported.height()), QImage::Format_ARGB32);
    mixed.fill(Qt::white);
    {
        QPainter painter(&mixed);
        painter.drawImage(0, 0, small);
        painter.drawImage(small.width() + 20, 0, unsupported);
    }
    expect(!decodeKeyPoolQrImage(mixed), "second symbol rejected even with unsupported text mode");
    auto corrupt = render(fixture);
    {
        QPainter painter(&corrupt);
        painter.fillRect(corrupt.width() / 2, corrupt.height() / 2,
            corrupt.width() / 2, corrupt.height() / 2, Qt::white);
    }
    expect(!decodeKeyPoolQrImage(corrupt), "unrecoverable corruption rejected");
    QImage plain(200, 200, QImage::Format_RGB32);
    plain.fill(Qt::white);
    expect(!decodeKeyPoolQrImage(plain), "blank image rejected");
    expect(!decodeKeyPoolQrImage(QImage{}), "null image rejected");
    QImage huge(4097, 21, QImage::Format_RGB32);
    huge.fill(Qt::white);
    expect(!decodeKeyPoolQrImage(huge), "oversized dimensions rejected");
    std::cout << "PASS " << count << " independent QR fixtures, rotations, scales, margins, RS correction, "
        << "transparency, ambiguity, corruption and bounds\n";
    return EXIT_SUCCESS;
}
