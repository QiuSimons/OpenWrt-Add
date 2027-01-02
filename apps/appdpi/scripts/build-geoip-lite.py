#!/usr/bin/env python3
"""从 ip2region v2/v3 xdb 生成小尺寸双栈 AGLT 库。

用法：
    python3 scripts/build-geoip-lite.py \
        --v4 ip2region_v4.xdb --v6 ip2region_v6.xdb --out ip2region_lite.aglt

保留档位 6 的信息：
  - 中国：国家|省|运营商|ISO（城市丢弃）
  - 海外：国家|0|0|ISO（省、城市、运营商丢弃）
  - 国家为空/"0"/Reserved 的记录映射到空串（字符串池索引 0）
  - IPv4 以 /32 起点合并相邻同值段；IPv6 以地址高 64 位（/64）量化后合并
  - 两张表都从 0 开始连续覆盖，起始有间隙时补空串段
  - 合并后用标准内网、本地、CGNAT、组播与广播网段覆写对应标注（ISO 保持 0）
"""

import argparse
import struct
import sys

XDB_HEADER_LEN = 256
XDB_VECTOR_LEN = 256 * 256 * 8
XDB_MIN_LEN = XDB_HEADER_LEN + XDB_VECTOR_LEN
XDB_SEG_V4 = 14
XDB_SEG_V6 = 38

AGLT_HDR_LEN = 24
AGLT_HDR_FMT = "<4sHHIIII"
AGLT_REC_V4 = 6
AGLT_REC_V6 = 10

# ISO-3166-1 alpha-2 到标准简体中文国家/地区名的完整映射：
# 249 个正式代码，外加 XK（科索沃）、EU（欧洲）、AP（亚太）等常见特殊码。
# 港澳台统一为中国香港、中国澳门、中国台湾，便于与 CN 并列按国家/地区筛选。
ISO_ZH = {
    "AD": "安道尔", "AE": "阿联酋", "AF": "阿富汗", "AG": "安提瓜和巴布达",
    "AI": "安圭拉", "AL": "阿尔巴尼亚", "AM": "亚美尼亚", "AO": "安哥拉",
    "AP": "亚太", "AQ": "南极洲", "AR": "阿根廷", "AS": "美属萨摩亚",
    "AT": "奥地利", "AU": "澳大利亚", "AW": "阿鲁巴", "AX": "奥兰群岛",
    "AZ": "阿塞拜疆", "BA": "波斯尼亚和黑塞哥维那", "BB": "巴巴多斯", "BD": "孟加拉",
    "BE": "比利时", "BF": "布基纳法索", "BG": "保加利亚", "BH": "巴林",
    "BI": "布隆迪", "BJ": "贝宁", "BL": "圣巴泰勒米", "BM": "百慕大",
    "BN": "文莱", "BO": "玻利维亚", "BQ": "博奈尔、圣尤斯特歇斯和萨巴", "BR": "巴西",
    "BS": "巴哈马", "BT": "不丹", "BV": "布维群岛", "BW": "博茨瓦纳",
    "BY": "白俄罗斯", "BZ": "伯利兹", "CA": "加拿大", "CC": "科科斯（基林）群岛",
    "CD": "刚果民主共和国", "CF": "中非共和国", "CG": "刚果共和国", "CH": "瑞士",
    "CI": "科特迪瓦", "CK": "库克群岛", "CL": "智利", "CM": "喀麦隆",
    "CN": "中国", "CO": "哥伦比亚", "CR": "哥斯达黎加", "CU": "古巴",
    "CV": "佛得角", "CW": "库拉索", "CX": "圣诞岛", "CY": "塞浦路斯",
    "CZ": "捷克", "DE": "德国", "DJ": "吉布提", "DK": "丹麦",
    "DM": "多米尼克", "DO": "多米尼加共和国", "DZ": "阿尔及利亚", "EC": "厄瓜多尔",
    "EE": "爱沙尼亚", "EG": "埃及", "EH": "西撒哈拉", "ER": "厄立特里亚",
    "ES": "西班牙", "ET": "埃塞俄比亚", "EU": "欧洲", "FI": "芬兰",
    "FJ": "斐济", "FK": "马尔维纳斯群岛", "FM": "密克罗尼西亚联邦", "FO": "法罗群岛",
    "FR": "法国", "GA": "加蓬", "GB": "英国", "GD": "格林纳达",
    "GE": "格鲁吉亚", "GF": "法属圭亚那", "GG": "根西岛", "GH": "加纳",
    "GI": "直布罗陀", "GL": "格陵兰", "GM": "冈比亚", "GN": "几内亚",
    "GP": "瓜德罗普", "GQ": "赤道几内亚", "GR": "希腊", "GS": "南乔治亚和南桑威奇群岛",
    "GT": "危地马拉", "GU": "关岛", "GW": "几内亚比绍", "GY": "圭亚那",
    "HK": "中国香港", "HM": "赫德岛和麦克唐纳群岛", "HN": "洪都拉斯", "HR": "克罗地亚",
    "HT": "海地", "HU": "匈牙利", "ID": "印度尼西亚", "IE": "爱尔兰",
    "IL": "以色列", "IM": "马恩岛", "IN": "印度", "IO": "英属印度洋领地",
    "IQ": "伊拉克", "IR": "伊朗", "IS": "冰岛", "IT": "意大利",
    "JE": "泽西岛", "JM": "牙买加", "JO": "约旦", "JP": "日本",
    "KE": "肯尼亚", "KG": "吉尔吉斯斯坦", "KH": "柬埔寨", "KI": "基里巴斯",
    "KM": "科摩罗", "KN": "圣基茨和尼维斯", "KP": "朝鲜", "KR": "韩国",
    "KW": "科威特", "KY": "开曼群岛", "KZ": "哈萨克斯坦", "LA": "老挝",
    "LB": "黎巴嫩", "LC": "圣卢西亚", "LI": "列支敦士登", "LK": "斯里兰卡",
    "LR": "利比里亚", "LS": "莱索托", "LT": "立陶宛", "LU": "卢森堡",
    "LV": "拉脱维亚", "LY": "利比亚", "MA": "摩洛哥", "MC": "摩纳哥",
    "MD": "摩尔多瓦", "ME": "黑山", "MF": "法属圣马丁", "MG": "马达加斯加",
    "MH": "马绍尔群岛", "MK": "北马其顿", "ML": "马里", "MM": "缅甸",
    "MN": "蒙古", "MO": "中国澳门", "MP": "北马里亚纳群岛", "MQ": "马提尼克",
    "MR": "毛里塔尼亚", "MS": "蒙特塞拉特", "MT": "马耳他", "MU": "毛里求斯",
    "MV": "马尔代夫", "MW": "马拉维", "MX": "墨西哥", "MY": "马来西亚",
    "MZ": "莫桑比克", "NA": "纳米比亚", "NC": "新喀里多尼亚", "NE": "尼日尔",
    "NF": "诺福克岛", "NG": "尼日利亚", "NI": "尼加拉瓜", "NL": "荷兰",
    "NO": "挪威", "NP": "尼泊尔", "NR": "瑙鲁", "NU": "纽埃",
    "NZ": "新西兰", "OM": "阿曼", "PA": "巴拿马", "PE": "秘鲁",
    "PF": "法属波利尼西亚", "PG": "巴布亚新几内亚", "PH": "菲律宾", "PK": "巴基斯坦",
    "PL": "波兰", "PM": "圣皮埃尔和密克隆", "PN": "皮特凯恩", "PR": "波多黎各",
    "PS": "巴勒斯坦", "PT": "葡萄牙", "PW": "帕劳", "PY": "巴拉圭",
    "QA": "卡塔尔", "RE": "留尼汪", "RO": "罗马尼亚", "RS": "塞尔维亚",
    "RU": "俄罗斯", "RW": "卢旺达", "SA": "沙特阿拉伯", "SB": "所罗门群岛",
    "SC": "塞舌尔", "SD": "苏丹", "SE": "瑞典", "SG": "新加坡",
    "SH": "圣赫勒拿、阿森松和特里斯坦-达库尼亚", "SI": "斯洛文尼亚", "SJ": "斯瓦尔巴和扬马延", "SK": "斯洛伐克",
    "SL": "塞拉利昂", "SM": "圣马力诺", "SN": "塞内加尔", "SO": "索马里",
    "SR": "苏里南", "SS": "南苏丹", "ST": "圣多美和普林西比", "SV": "萨尔瓦多",
    "SX": "荷属圣马丁", "SY": "叙利亚", "SZ": "斯威士兰", "TC": "特克斯和凯科斯群岛",
    "TD": "乍得", "TF": "法属南部领地", "TG": "多哥", "TH": "泰国",
    "TJ": "塔吉克斯坦", "TK": "托克劳", "TL": "东帝汶", "TM": "土库曼斯坦",
    "TN": "突尼斯", "TO": "汤加", "TR": "土耳其", "TT": "特立尼达和多巴哥",
    "TV": "图瓦卢", "TW": "中国台湾", "TZ": "坦桑尼亚", "UA": "乌克兰",
    "UG": "乌干达", "UM": "美国本土外小岛屿", "US": "美国", "UY": "乌拉圭",
    "UZ": "乌兹别克斯坦", "VA": "梵蒂冈", "VC": "圣文森特和格林纳丁斯", "VE": "委内瑞拉",
    "VG": "英属维尔京群岛", "VI": "美属维尔京群岛", "VN": "越南", "VU": "瓦努阿图",
    "WF": "瓦利斯和富图纳", "WS": "萨摩亚", "XK": "科索沃", "YE": "也门",
    "YT": "马约特", "ZA": "南非", "ZM": "赞比亚", "ZW": "津巴布韦",
}

# 记录里出现但 ISO_ZH 未收录的两字母代码；构建结束时汇总报告。
UNMAPPED_ISOS: set[str] = set()

# 标准内网/本地/保留网段。IPv4 以 /32、IPv6 以高 64 位（/64）为坐标，
# 区间均含端点；覆写值保持四段 AGLT 字段中的 ISO 为 "0"。
V4_OVERLAYS = (
    (0x0A000000, 0x0AFFFFFF, "局域网|0|内网IP|0"),          # 10.0.0.0/8
    (0xAC100000, 0xAC1FFFFF, "局域网|0|内网IP|0"),          # 172.16.0.0/12
    (0xC0A80000, 0xC0A8FFFF, "局域网|0|内网IP|0"),          # 192.168.0.0/16
    (0x7F000000, 0x7FFFFFFF, "局域网|0|本机回环|0"),        # 127.0.0.0/8
    (0xA9FE0000, 0xA9FEFFFF, "局域网|0|链路本地|0"),        # 169.254.0.0/16
    (0x64400000, 0x647FFFFF, "运营商内网|0|CGNAT|0"),        # 100.64.0.0/10
    (0xE0000000, 0xEFFFFFFF, "组播地址|0|组播地址|0"),      # 224.0.0.0/4
    (0xFFFFFFFF, 0xFFFFFFFF, "广播地址|0|广播地址|0"),      # 255.255.255.255/32
)
V6_OVERLAYS = (
    (0x0000000000000000, 0x0000000000000000, "局域网|0|本机回环|0"),   # ::/64
    (0xFC00000000000000, 0xFDFFFFFFFFFFFFFF, "局域网|0|内网IP|0"),   # fc00::/7
    (0xFE80000000000000, 0xFEBFFFFFFFFFFFFF, "局域网|0|链路本地|0"), # fe80::/10
    (0xFF00000000000000, 0xFFFFFFFFFFFFFFFF, "组播地址|0|组播地址|0"), # ff00::/8
)


class BuildError(Exception):
    pass


def read_xdb(path, want_version):
    """读取并校验 xdb 头部，返回 (data, ip_version, seg_size, start, count)。"""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise BuildError(f"读取 {path} 失败: {e}") from e

    if len(data) < XDB_MIN_LEN:
        raise BuildError(f"{path} 不是有效的 xdb（仅 {len(data)} 字节）")

    version, _policy, _created, start, end, ip_ver, _runtime = struct.unpack_from(
        "<HHIIIHH", data, 0
    )
    if version == 2:
        ip_ver = 4
    elif version != 3:
        raise BuildError(f"{path} 的 xdb 版本 {version} 不受支持")
    if ip_ver not in (4, 6):
        raise BuildError(f"{path} 的 IP 版本 {ip_ver} 不受支持")
    if ip_ver != want_version:
        raise BuildError(f"{path} 是 v{ip_ver} xdb，但该参数需要 v{want_version}")
    if start < XDB_MIN_LEN or end < start:
        raise BuildError(f"{path} 的段索引区越界（start={start} end={end}）")

    seg_size = XDB_SEG_V4 if ip_ver == 4 else XDB_SEG_V6
    if (end - start) % seg_size != 0:
        raise BuildError(f"{path} 的段索引区长度不是 {seg_size} 的倍数")
    if end + seg_size > len(data):
        raise BuildError(f"{path} 的段索引区超出文件末尾")
    count = (end - start) // seg_size + 1
    return data, ip_ver, seg_size, start, count


def normalize_record(raw):
    """把 xdb 的 5 字段记录规范成 4 字段 AGLT 字符串。"""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise BuildError(f"记录不是合法 UTF-8: {e}") from e

    parts = text.split("|")[:5]
    while len(parts) < 5:
        parts.append("")
    country, province, _city, isp, iso = parts

    def nz(value):
        return "0" if value in ("", "0") else value

    # xdb 的国家名中英混杂（同是美国，既有 "美国" 也有 "United States"）。
    # 只要 ISO 合法就统一换成中文名，同时把原始 ISO 留在第 4 段，让策略
    # 规则按 "US" 或 "美国" 都能匹配。
    iso_key = iso.strip().upper()
    if iso_key:
        zh = ISO_ZH.get(iso_key)
        if zh is not None:
            country = zh
        elif len(iso_key) == 2 and iso_key.isascii() and iso_key.isalpha():
            UNMAPPED_ISOS.add(iso_key)

    if country in ("", "0", "Reserved"):
        return ""
    if country == "中国":
        return f"{country}|{nz(province)}|{nz(isp)}|{nz(iso)}"
    return f"{country}|0|0|{nz(iso)}"


def collect_records(data, path, ip_ver, seg_size, start, count):
    """扫描段索引，返回 [(量化起点, 规范化字符串)]。

    IPv6 的量化起点是段起始地址的高 64 位；同一个 /64 内出现多个段时，
    后出现的段覆盖前者（它代表该 /64 里更靠后的取值）。最后合并相邻同值
    段，并在起点不是 0 时补一条空串段。
    """
    records = []
    cache = {}
    prev_start = None

    for i in range(count):
        off = start + i * seg_size
        if ip_ver == 4:
            seg_start, seg_end, dlen, dptr = struct.unpack_from("<IIHI", data, off)
            key = seg_start
            sort_key = seg_start
        else:
            s_hi, s_lo, e_hi, e_lo = struct.unpack_from(">QQQQ", data, off)
            dlen, dptr = struct.unpack_from("<HI", data, off + 32)
            seg_start, seg_end = (s_hi, s_lo), (e_hi, e_lo)
            key = s_hi
            sort_key = (s_hi, s_lo)

        if prev_start is not None and sort_key < prev_start:
            raise BuildError(f"{path} 的段起点未按升序排列（第 {i} 项）")
        prev_start = sort_key
        if seg_end < seg_start:
            raise BuildError(f"{path} 的第 {i} 段起止颠倒")
        if dptr + dlen > len(data):
            raise BuildError(f"{path} 的第 {i} 段数据越界")

        cache_key = (dptr, dlen)
        value = cache.get(cache_key)
        if value is None:
            value = normalize_record(data[dptr : dptr + dlen])
            cache[cache_key] = value

        if records and records[-1][0] == key:
            records[-1] = (key, value)
        else:
            if records and key < records[-1][0]:
                raise BuildError(f"{path} 的量化起点未按升序排列（第 {i} 项）")
            records.append((key, value))

    if not records or records[0][0] != 0:
        records.insert(0, (0, ""))

    merged = []
    for key, value in records:
        if merged and merged[-1][1] == value:
            continue
        merged.append((key, value))
    return merged


def overlay_ranges(segs, overlays):
    """把 (start, end, val) 闭区间精确覆写到连续段列表。

    segs 为按起点严格升序的 [(start, val)]，首段从 0 开始，末段一直延伸
    到地址空间末尾。overlays 中后给出的区间优先；覆写完成后重新合并相邻
    同值段，返回仍为从 0 开始、严格升序且无间隙的段列表。
    """
    if not segs or segs[0][0] != 0:
        raise BuildError("连续段列表必须从 0 开始")
    for i in range(1, len(segs)):
        if segs[i][0] <= segs[i - 1][0]:
            raise BuildError("连续段列表的起点必须严格升序")

    max_coord = segs[-1][0]
    for start, end, _value in overlays:
        if start < 0 or end < start:
            raise BuildError(f"覆写区间非法: [{start}, {end}]")
        max_coord = max(max_coord, end)

    if max_coord <= 0xFFFFFFFF:
        domain_max = 0xFFFFFFFF
    elif max_coord <= 0xFFFFFFFFFFFFFFFF:
        domain_max = 0xFFFFFFFFFFFFFFFF
    else:
        raise BuildError(f"覆写坐标超出 64 位: {max_coord}")

    points = {start for start, _value in segs}
    for start, end, _value in overlays:
        if end > domain_max:
            raise BuildError(f"覆写区间超出地址空间: [{start}, {end}]")
        points.add(start)
        if end < domain_max:
            points.add(end + 1)

    merged = []
    seg_idx = 0
    for point in sorted(points):
        while seg_idx + 1 < len(segs) and segs[seg_idx + 1][0] <= point:
            seg_idx += 1
        value = segs[seg_idx][1]
        for start, end, overlay_value in overlays:
            if start <= point <= end:
                value = overlay_value
        if not merged or merged[-1][1] != value:
            merged.append((point, value))
    return merged


def make_string_pool():
    """索引 0 固定为空串，其余字符串去重后按 NUL 结尾追加。"""
    index = {b"": 0}
    offsets = [0]
    pool = bytearray(b"\x00")

    def intern(value):
        raw = value.encode("utf-8")
        if b"\x00" in raw:
            raise BuildError("字段中出现 NUL，无法写入字符串池")
        found = index.get(raw)
        if found is not None:
            return found
        if len(offsets) >= 65535:
            raise BuildError("唯一字符串数超过 65535")
        if len(pool) + len(raw) + 1 > 0xFFFFFFFF:
            raise BuildError("字符串池超过 4GiB，超出 uint32 偏移范围")
        idx = len(offsets)
        index[raw] = idx
        offsets.append(len(pool))
        pool.extend(raw)
        pool.append(0)
        return idx

    return intern, offsets, pool


def write_aglt(path, offsets, pool, v4_table, v6_table):
    str_count = len(offsets)
    v4_count = len(v4_table)
    v6_count = len(v6_table)
    pool_size = len(pool)
    total = (
        AGLT_HDR_LEN
        + str_count * 4
        + pool_size
        + v4_count * AGLT_REC_V4
        + v6_count * AGLT_REC_V6
    )

    header = struct.pack(
        AGLT_HDR_FMT, b"AGLT", 1, 64, v4_count, v6_count, str_count, pool_size
    )
    table4 = bytearray(v4_count * AGLT_REC_V4)
    for i, (start, str_idx) in enumerate(v4_table):
        struct.pack_into("<IH", table4, i * AGLT_REC_V4, start, str_idx)
    table6 = bytearray(v6_count * AGLT_REC_V6)
    for i, (start_hi, str_idx) in enumerate(v6_table):
        struct.pack_into("<QH", table6, i * AGLT_REC_V6, start_hi, str_idx)

    try:
        with open(path, "wb") as f:
            f.write(header)
            f.write(struct.pack(f"<{str_count}I", *offsets))
            f.write(pool)
            f.write(table4)
            f.write(table6)
    except OSError as e:
        raise BuildError(f"写入 {path} 失败: {e}") from e

    return v4_count, v6_count, str_count, total


def main():
    parser = argparse.ArgumentParser(
        description="从 ip2region v2/v3 xdb 生成档位 6 的小尺寸 AGLT 库"
    )
    parser.add_argument("--v4", required=True, help="ip2region v4 xdb 文件")
    parser.add_argument("--v6", required=True, help="ip2region v6 xdb 文件")
    parser.add_argument("--out", required=True, help="输出的 aglt 文件")
    args = parser.parse_args()

    try:
        data4, v4_ver, v4_seg, v4_start, v4_count = read_xdb(args.v4, 4)
        data6, v6_ver, v6_seg, v6_start, v6_count = read_xdb(args.v6, 6)

        intern, offsets, pool = make_string_pool()

        v4_raw = collect_records(data4, args.v4, v4_ver, v4_seg, v4_start, v4_count)
        del data4
        v4_raw = overlay_ranges(v4_raw, V4_OVERLAYS)
        v4_table = [(key, intern(value)) for key, value in v4_raw]
        del v4_raw

        v6_raw = collect_records(data6, args.v6, v6_ver, v6_seg, v6_start, v6_count)
        del data6
        v6_raw = overlay_ranges(v6_raw, V6_OVERLAYS)
        v6_table = [(key, intern(value)) for key, value in v6_raw]
        del v6_raw

        v4_count, v6_count, str_count, total = write_aglt(
            args.out, offsets, pool, v4_table, v6_table
        )
    except BuildError as e:
        print(f"错误: {e}", file=sys.stderr)
        return 1

    print(f"v4 段数: {v4_count}")
    print(f"v6 段数: {v6_count}")
    print(f"唯一字符串数: {str_count}")
    print(f"文件总字节数: {total}")
    print(f"未映射 ISO 码: {len(UNMAPPED_ISOS)}")
    if UNMAPPED_ISOS:
        print("未映射的 ISO 码: " + " ".join(sorted(UNMAPPED_ISOS)), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
