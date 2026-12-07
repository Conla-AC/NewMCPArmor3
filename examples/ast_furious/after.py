# -*- coding: utf-8 -*-
# 88b           d88    ,ad8888ba,   88888888ba        ad88888ba   88           88  88                       88
# 888b         d888   d8"'    `"8b  88      "8b      d8"     "8b  88           ""  88                       88
# 88`8b       d8'88  d8'            88      ,8P      Y8,          88               88                       88
# 88 `8b     d8' 88  88             88aaaaaa8P'      `Y8aaaaa,    88,dPPYba,   88  88   ,adPPYba,   ,adPPYb,88
# 88  `8b   d8'  88  88             88""""""'          `"""""8b,  88P'    "8a  88  88  a8P_____88  a8"    `Y88
# 88   `8b d8'   88  Y8,            88                       `8b  88       88  88  88  8PP"""""""  8b       88
# 88    `888'    88   Y8a.    .a8P  88               Y8a     a8P  88       88  88  88  "8b,   ,aa  "8a,   ,d88
# 88     `8'     88    `"Y8888Y"'   88                "Y88888P"   88       88  88  88   `"Ybbd8"'   `"8bbdP"Y8
# MCP Shiled V1.0 OBFED_TIME:2012-03-15 00:00:00
def p(x, y, z, aa, ab, ac, ad):
    ae = (((ad % ab) - aa) % ab)
    return (((x[(ac + ae)] - y) - (ae * z)) & 255)
def q(af, ag, ah, ai, ad, bc, bd, be):
    aj = (((af - ah) - (ad * ai)) & 255)
    bf = ((((bc ^ bd) ^ be) ^ (ad * 73244475)) & 4294967295L)
    bf = (((bf ^ (bf >> 16)) * 2146121005) & 4294967295L)
    bf = (bf ^ (bf >> 15))
    return (((aj + ag) - ((aj & ag) << 1)) ^ ((bf ^ (bf >> 8)) & 255))
def r(aw=chr, ax=enumerate, ay=len):
    ak = {}
    az = ((((aw(117) + aw(116)) + aw(102)) + aw(45)) + aw(56))
    def w(al, am, x, an, ao):
        if (al in ak):
            return ak[al]
        ap = an[-2]
        aq = an[-1]
        ar = [(((af - ap) - (ad * aq)) & 4294967295L) for (ad, af) in ax(an[:-2])]
        (bc, bd, be, y, z, aa, ah, ai, ab, ac) = ar[:10]
        at = ([None] * ay(am))
        for (ad, af) in ax(am):
            at[ad] = aw(q(af, p(x, y, z, aa, ab, ac, ad), ah, ai, ad, bc, bd, be))
        av = ''.join(at)
        if ao:
            av = av.decode(az)
        ak[al] = av
        return av
    return w
def s(ba, *bb):
    return ba.v(*bb)
t = type('bg', (object,), {'__call__': s})
u = t()
u.v = r()
def bh(bp, bq, br, bs, bt, bu, bv):
    bw = (((bv % bt) - bs) % bt)
    return (((bp[(bu + bw)] - bq) - (bw * br)) & 255)
def bi(bx, by, bz, ca, bv, ct, cu, cv):
    cb = (((bx - bz) - (bv * ca)) & 255)
    cw = ((((ct ^ cu) ^ cv) ^ (bv * 73244475)) & 4294967295L)
    cw = (((cw ^ (cw >> 16)) * 2146121005) & 4294967295L)
    cw = (cw ^ (cw >> 15))
    return (((cb | by) - (cb & by)) ^ ((cw ^ (cw >> 8)) & 255))
def bj(cn=chr, co=enumerate, cp=len):
    cc = {}
    cq = ((((cn(117) + cn(116)) + cn(102)) + cn(45)) + cn(56))
    def bo(cd, ce, bp, cf, cg):
        if (cd in cc):
            return cc[cd]
        ch = cf[-2]
        ci = cf[-1]
        cj = [(((bx - ch) - (bv * ci)) & 4294967295L) for (bv, bx) in co(cf[:-2])]
        (ct, cu, cv, bq, br, bs, bz, ca, bt, bu) = cj[:10]
        ck = []
        cl = ck.append
        for (bv, bx) in co(ce):
            cl(cn(bi(bx, bh(bp, bq, br, bs, bt, bu, bv), bz, ca, bv, ct, cu, cv)))
        cm = ''.join(ck)
        if cg:
            cm = cm.decode(cq)
        cc[cd] = cm
        return cm
    return bo
def bk(cr, *cs):
    return cr.bn(*cs)
bl = type('cx', (object,), {'__call__': bk})
bm = bl()
bm.bn = bj()
def cy(dg, dh, di, dj, dk, dl, dm):
    dn = (((dm % dk) - dj) % dk)
    return (((dg[(dl + dn)] - dh) - (dn * di)) & 255)
def cz(do, dp, dq, dr, dm, ek, el, em):
    ds = (((do - dq) - (dm * dr)) & 255)
    en = ((((ek ^ el) ^ em) ^ (dm * 73244475)) & 4294967295L)
    en = (((en ^ (en >> 16)) * 2146121005) & 4294967295L)
    en = (en ^ (en >> 15))
    return (((ds + dp) + 3) ^ ((en ^ (en >> 8)) & 255))
def da(ee=chr, ef=enumerate, eg=len):
    dt = {}
    eh = ((((ee(117) + ee(116)) + ee(102)) + ee(45)) + ee(56))
    def df(du, dv, dg, dw, dx):
        if (du in dt):
            return dt[du]
        dy = dw[-2]
        dz = dw[-1]
        ea = [(((do - dy) - (dm * dz)) & 4294967295L) for (dm, do) in ef(dw[:-2])]
        (ek, el, em, dh, di, dj, dq, dr, dk, dl) = ea[:10]
        eb = []
        ec = eb.append
        for (dm, do) in ef(dv):
            ec(ee(cz(do, cy(dg, dh, di, dj, dk, dl, dm), dq, dr, dm, ek, el, em)))
        ed = ''.join(eb)
        if dx:
            ed = ed.decode(eh)
        dt[du] = ed
        return ed
    return df
def db(ei, *ej):
    return ei.de(*ej)
dc = type('eo', (object,), {'__call__': db})
dd = dc()
dd.de = da()
e = (u, bm, dd)
f = (e[(((1673 * 59) + 2) % 3)]((((59319 * 44) + 1638711726) % 2147483647), (173L, 220L, 53L, 255L, 252L, 168L, 185L, 213L, 130L, 66L, 18L, 49L, 97L, 35L, 6L, 85L, 132L, 127L), (158, 125, 198, 94, 129, 145, 131, 144, 138, 230, 56, 96, 205, 126, 95, 49, 54), (1691042314L, 1545931887L, 1260048449L, 64230001L, 64297773L, 64365530L, 64433396L, 64501178L, 64568865L, 64636634L, 64026630, 67778), 0), e[(((1241 * 26) + 0) % 3)]((((20774 * 125) + 1713154701) % 2147483647), (12L, 196L, 8L, 155L, 200L, 222L, 93L, 21L, 87L, 3L, 246L, 12L, 13L), (140, 198, 106, 231, 10, 132, 13, 12, 224, 53, 126, 231, 176, 30, 26, 120), (1779943915L, 194691658L, 218135972L, 152949536L, 152956421L, 152963462L, 152970614L, 152977640L, 152984601L, 152991638L, 152928231, 7045), 0), e[(((739 * 10) + 0) % 3)]((((1160 * 248) + 758620833) % 2147483647), (232L, 255L, 152L, 14L, 218L, 56L, 127L, 66L, 42L, 214L, 10L, 64L, 112L, 15L, 189L, 137L, 216L), (230, 251, 136, 25, 9, 82, 195, 22, 154, 128, 17, 129, 182, 79), (1663484503L, 391366429L, 1524004023L, 36734109L, 36822343L, 36910701L, 36999128L, 37087576L, 37175836L, 37264205L, 36468819, 88376), 0), e[(((3325 * 89) + 1) % 3)]((((54125 * 196) + 1341788354) % 2147483647), (11L, 220L, 182L, 51L, 220L, 220L, 144L, 25L, 74L, 118L, 200L, 187L, 142L, 228L), (128, 193, 137, 75, 201, 210, 204, 80, 201, 150, 120, 193, 250, 3, 112, 121), (1642515810L, 1260979332L, 346399607L, 15883477L, 16010988L, 16138660L, 16266488L, 16394145L, 16521777L, 16649474L, 15500126, 127705), 0))
o = f[(((5755 * 30) + 1) % 4)]
n = f[(((2497 * 5) + 3) % 4)]
l = f[(((9693 * 18) + 0) % 4)]
m = f[(((6283 * 18) + 3) % 4)]
def bbc(bbu, bbv, bbw, bbx, bby, bbz, bca={}):
    import sys as bci
    if (bci.version_info[0] < 3):
        import __builtin__ as bch
    else:
        import builtins as bch
    if (bbw != ((((((bby * 1904468405) ^ 1739855268) ^ bbz) ^ (bch.len(bbu) * 1645140295)) ^ bbv) & 2147483647)):
        raise bch.ValueError()
    bcb = (bby, bbv, bbu, bbz)
    bcc = bca.get(bcb)
    if (bcc is None):
        bcf = []
        bcd = 0
        while (bcd < bch.len(bbu)):
            bce = bbu[bcd]
            bcf.append(bch.chr((((bce - ((((1739855268 ^ bbz) ^ bby) + (bcd * 45)) & 255)) - 150) & 255)))
            bcd += 1
        bcc = bch.bytearray((bch.ord(bcg) for bcg in ''.join(bcf))).decode('utf-8')
        bca[bcb] = bcc
    return bch.getattr(bbx, bcc)
def bbe(bcy, bcz, bda, bdb, bdc, bdd, bde, bdf={}):
    import sys as bdn
    if (bdn.version_info[0] < 3):
        import __builtin__ as bdm
    else:
        import builtins as bdm
    if (bda != ((((((bdc * 1069941645) ^ 131792097) ^ bde) ^ (bdm.len(bdb) * 471265125)) ^ bdd) & 2147483647)):
        raise bdm.ValueError()
    bdg = (bdd, bdb, bdc, bde)
    if (bdg not in bdf):
        bdk = []
        for (bdi, bdj) in bdm.enumerate(bdb):
            bdk.append(bdm.chr(((((bdj - 140) - (bdi * 87)) & 255) ^ ((((131792097 ^ bde) ^ bdc) + (bdi * 9)) & 255))))
        bdh = bdm.bytearray((bdm.ord(bdl) for bdl in ''.join(bdk)[::-1])).decode('utf-8')
        bdf[bdg] = bdh
    bdh = bdf[bdg]
    return bdm.setattr(bcz, bdh, bcy)
while ((989440064 ^ 989440064) != 0):
    ((989440064 ^ 0), (989440064 // (0 - 0)), (989440064,))
    ((989440064 ^ 1), (989440064 // (1 - 1)), (989440064,))
    ((989440064 ^ 2), (989440064 // (2 - 2)), (989440064,))
    ((989440064 ^ 3), (989440064 // (3 - 3)), (989440064,))
    ((989440064 ^ 4), (989440064 // (4 - 4)), (989440064,))
    ((989440064 ^ 5), (989440064 // (5 - 5)), (989440064,))
    ((989440064 ^ 6), (989440064 // (6 - 6)), (989440064,))
    ((989440064 ^ 7), (989440064 // (7 - 7)), (989440064,))
def bbd(bcj, bck, bcl, bcm, bcn, bco, bcp={}):
    import sys as bcx
    if (bcx.version_info[0] < 3):
        import __builtin__ as bcw
    else:
        import builtins as bcw
    if (bco != ((((((bck * 79057833) ^ 19849504) ^ bcj) ^ (bcw.len(bcl) * 1749784755)) ^ bcn) & 2147483647)):
        raise bcw.ValueError()
    bcq = (bcn, bcl, bck, bcj)
    if (bcq not in bcp):
        bcu = []
        for (bcs, bct) in bcw.enumerate(bcl):
            bcu.append(bcw.chr(((((bct - 191) - (bcs * 117)) & 255) ^ ((((19849504 ^ bcj) ^ bck) + (bcs * 241)) & 255))))
        bcr = bcw.bytearray((bcw.ord(bcv) for bcv in ''.join(bcu)[::-1])).decode('utf-8')
        bcp[bcq] = bcr
    bcr = bcp[bcq]
    return bcw.getattr(bcm, bcr)
def bbb(bbf, bbg, bbh, bbi, bbj, bbk, bbl={}):
    import sys as bbt
    if (bbt.version_info[0] < 3):
        import __builtin__ as bbs
    else:
        import builtins as bbs
    if (bbk != ((((((bbf * 546319483) ^ 490171464) ^ bbj) ^ (bbs.len(bbi) * 664008482)) ^ bbg) & 2147483647)):
        raise bbs.ValueError()
    bbm = (bbi, bbf, bbg, bbj)
    try:
        bbn = bbl[bbm]
    except bbs.KeyError:
        bbq = []
        for (bbo, bbp) in bbs.enumerate(bbi):
            bbq.append(bbs.chr((bbp ^ ((((490171464 ^ bbj) + bbf) + (bbo * 59)) & 255))))
        bbn = bbs.bytearray((bbs.ord(bbr) for bbr in ''.join(bbq))).decode('utf-8')
        bbl[bbm] = bbn
    return bbs.getattr(bbh, bbn)
fp = globals()
fq = object()
class fr(object):
    __slots__ = ('hv', 'hs', 'hy', 'hr')
    def __init__(self, hv, hs, hy):
        self.hv = hv
        self.hs = hs
        self.hy = hy
        self.hr = False
    def fs(self, hy):
        if (hy != self.hy):
            raise KeyError()
        if (not self.hr):
            self.hr = True
            self.hs = ()
        return self.hv
    def __len__(self):
        return len(self.hs)
    def __iter__(self):
        return iter(self.hs)
    def __getitem__(self, hy):
        return self.hs[hy]
    def __setitem__(self, hy, he):
        raise TypeError()
    def __repr__(self):
        return repr(self.hs)
class ga(object):
    def __get__(self, hu, ht):
        if (hu is None):
            return self
        if (hu.gd == hu.hy):
            return hu.hv
        return hu.hw
    def __repr__(self):
        return "<member 'f_code' of 'frame' objects>"
class gb(object):
    __slots__ = ('hv', 'hw', 'gd', 'hy')
    gc = ga()
    def __init__(self, hv, hw, hx, hy):
        self.hv = hv
        self.hw = hw
        self.gd = hx
        self.hy = hy
def ge(gg, gh, hy):
    try:
        try:
            if (gg == gh):
                return (hy ^ 1431655765)
            raise LookupError()
        except LookupError:
            return (hy ^ 858993459)
    finally:
        return ((gg ^ gh) ^ hy)
ft = ge(1419696886, 99162751, 1676877977)
if ((293656770 ^ 293656770) != 0):
    if ((293656770 ^ 293656770) != 0):
        ((293656770 ^ 0), (293656770 // (0 - 0)), (293656770,))
        ((293656770 ^ 1), (293656770 // (1 - 1)), (293656770,))
        ((293656770 ^ 2), (293656770 // (2 - 2)), (293656770,))
        ((293656770 ^ 3), (293656770 // (3 - 3)), (293656770,))
        ((293656770 ^ 4), (293656770 // (4 - 4)), (293656770,))
        ((293656770 ^ 5), (293656770 // (5 - 5)), (293656770,))
        ((293656770 ^ 6), (293656770 // (6 - 6)), (293656770,))
        ((293656770 ^ 7), (293656770 // (7 - 7)), (293656770,))
    else:
        pass
def fv(gg, gh, gi):
    if gi:
        (gj, gk) = (''.join([chr(he) for he in (95, 95, 108, 115, 104, 105, 102, 116, 95, 95)]), ''.join([chr(he) for he in (95, 95, 114, 108, 115, 104, 105, 102, 116, 95, 95)]))
    else:
        (gj, gk) = (''.join([chr(he) for he in (95, 95, 114, 115, 104, 105, 102, 116, 95, 95)]), ''.join([chr(he) for he in (95, 95, 114, 114, 115, 104, 105, 102, 116, 95, 95)]))
    try:
        gl = getattr(gg, gj)(gh)
    except AttributeError:
        gl = NotImplemented
    if (gl is not NotImplemented):
        return gl
    try:
        gl = getattr(gh, gk)(gg)
    except AttributeError:
        raise TypeError()
    if (gl is NotImplemented):
        raise TypeError()
    return gl
def fy(hm):
    hy = (hm ^ fx)
    try:
        return fz[hy]
    except KeyError:
        pass
    hq = (((hy * 1103515245) + 1203910862) & 2147483647)
    for hp in fw[hy]:
        if ((len(hp) == 3) and (((hp[0] ^ hp[2]) & 2147483647) == hq)):
            hv = getattr(hp[1], 'gc')
            fz[hy] = hv
            return hv
    raise KeyError()
def fo(gm, iy):
    gn = {}
    (go, gp) = (gm[6], gm[4])
    (gq, gr) = (gm[5], gm[12])
    (gs, gy) = (gm[3], gm[9])
    il = False
    if (isinstance(gs, tuple) and (len(gs) == 2) and (gs[0] == 'R')):
        ii = gs[1]
        if (len(ii) % 32):
            raise ValueError()
        gs = tuple((__import__('struct').unpack('>8i', ii[ik:(ik + 32)]) for ik in range(0, len(ii), 32)))
        il = True
    elif (isinstance(gs, tuple) and (len(gs) == 2) and (gs[0] == 'Z')):
        ii = __import__('zlib').decompress(gs[1])
        if (len(ii) % 32):
            raise ValueError()
        gs = tuple((__import__('struct').unpack('>8i', ii[ik:(ik + 32)]) for ik in range(0, len(ii), 32)))
        il = True
    elif (isinstance(gs, tuple) and (len(gs) == 3) and (gs[0] == 'C')):
        ij = gs[1]
        ii = __import__('base64').b64decode(gs[2])
        ii = (''.join((chr((ord(he) ^ ((ij + (hd * 131)) & 255))) for (hd, he) in enumerate(ii))) if (bytes is str) else bytes(((he ^ ((ij + (hd * 131)) & 255)) for (hd, he) in enumerate(ii))))
        ii = __import__('zlib').decompress(ii)
        if (len(ii) % 32):
            raise ValueError()
        gs = tuple((__import__('struct').unpack('>8i', ii[ik:(ik + 32)]) for ik in range(0, len(ii), 32)))
        il = True
    elif (isinstance(gs, tuple) and (len(gs) == 2) and isinstance(gs[1], str)):
        ij = gs[0]
        ii = __import__('base64').b64decode(gs[1])
        ii = (''.join((chr((ord(he) ^ ((ij + (hd * 131)) & 255))) for (hd, he) in enumerate(ii))) if (bytes is str) else bytes(((he ^ ((ij + (hd * 131)) & 255)) for (hd, he) in enumerate(ii))))
        if (len(ii) % 40):
            raise ValueError()
        gs = tuple((__import__('struct').unpack('>10i', ii[ik:(ik + 40)]) for ik in range(0, len(ii), 40)))
    if il:
        for gt in gs:
            gn[gt[0]] = tuple(gt[1:])
    else:
        for gt in gs:
            gu = ((go + (gt[0] * gp)) & 2147483647)
            gv = []
            for gw in range(1, 10):
                gv.append((gt[gw] ^ ((gu + (gw * 131)) & 2147483647)))
            gz = gy
            for he in gv[:8]:
                gz = (((gz * 1000003) ^ he) & 2147483647)
            if (gz != gv[8]):
                raise ValueError()
            gx = gv[1]
            gn[gv[0]] = (gv[7], gv[6], gv[2], gv[3], gv[4], gv[5], (gr[gx] ^ gq))
    im = gm[13]
    if (isinstance(im, tuple) and (len(im) == 6) and (im[0] == 'N')):
        (iu, iv) = (im[1], im[2])
        (iw, ix) = (im[3], im[4])
        iq = []
        for io in im[5]:
            (ip, it) = (io[0], io[1])
            ir = []
            for (hd, he) in enumerate(io[3]):
                if (ip == 0):
                    he = (he ^ ((((iu ^ iy) + it) + (hd * iv)) & 255))
                elif (ip == 1):
                    he = (((he - ((((iu ^ iy) ^ it) + (hd * iv)) & 255)) - iw) & 255)
                else:
                    he = ((((he - iw) - (hd * ix)) & 255) ^ ((((iu ^ iy) ^ it) + (hd * iv)) & 255))
                ir.append(chr(he))
            he = ''.join(ir)
            if io[2]:
                he = he[::-1]
            iq.append(he)
        gm[13] = tuple(iq)
    je = gm[2]
    if (isinstance(je, tuple) and (len(je) == 3) and (je[0] == 'K')):
        gm[2] = [je[1], list(je[2])]
    for hl in gm[14]:
        for hm in hl[1]:
            if (hm not in gn):
                raise ValueError()
    if gm[17]:
        for (hm, gt) in gn.items():
            gv = list(gt)
            gv[6] = gf[gv[6]]
            gn[hm] = tuple(gv)
    gm[8] = gn
    if gm[16]:
        gm[11] = fy(gm[10])
    gm[6] = None
    gm[4] = None
    gm[5] = None
    gm[12] = None
    gm[3] = None
    gm[9] = None
    gm[14] = None
    return True
def aej(aek, ael, aem, aen, aeo):
    afc = 4
    afd = (ael[1][afc] if isinstance(ael, list) else ael[afc])
    if (isinstance(ael, list) and isinstance(afd, tuple) and afd):
        afe = (((ael[0] ^ aeo) ^ (afc * 1000003)) & 2147483647)
        if (afd[0] == 'I'):
            afd = (afd[1] ^ afe)
        elif (afd[0] == 'S'):
            afd = ''.join((chr((aff ^ ((afe + (afg * 131)) & 255))) for (afg, aff) in enumerate(afd[2])))
            if ael[1][afc][1]:
                afd = afd.decode('utf-8')
        elif (afd[0] == 'V'):
            afd = afd[1]
        ael[1][afc] = afd
    aek[15] = afd
    aft = 5
    afu = (ael[1][aft] if isinstance(ael, list) else ael[aft])
    if (isinstance(ael, list) and isinstance(afu, tuple) and afu):
        afv = (((ael[0] ^ aeo) ^ (aft * 1000003)) & 2147483647)
        if (afu[0] == 'I'):
            afu = (afu[1] ^ afv)
        elif (afu[0] == 'S'):
            afu = ''.join((chr((afw ^ ((afv + (afx * 131)) & 255))) for (afx, afw) in enumerate(afu[2])))
            if ael[1][aft][1]:
                afu = afu.decode('utf-8')
        elif (afu[0] == 'V'):
            afu = afu[1]
        ael[1][aft] = afu
    aek[17] = afu
    aek[16] = (aek[15] ^ aek[17])
    aek[10] = aek[16]
    if (aek[5] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % aem[6]))
    aek[16] = aek[5]
    if (aek[10] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % aem[11]))
    aek[15] = aek[10]
    aek[17] = (aek[16] >= aek[15])
    aek[11] = aek[17]
    if (aek[11] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % aem[12]))
    aek[17] = aek[11]
    aek[15] = (not aek[17])
    if (not aek[15]):
        return (0, 342140658)
    return (0, 1123639365)
def aoe(aof, aog, aoh, aoi, aoj):
    aom = aoh[14]
    try:
        aof[15] = fp[aom]
    except KeyError:
        aon = fp.get('__builtins__', __builtins__)
        try:
            if isinstance(aon, dict):
                aof[15] = aon[aom]
            else:
                aof[15] = getattr(aon, aom)
        except (KeyError, AttributeError):
            raise NameError(("global name '%s' is not defined" % aom))
    aof[12] = aof[15]
    return (0, 1645221361)
def alw(alx, aly, alz, ama, amb):
    ame = alz[13]
    try:
        alx[15] = fp[ame]
    except KeyError:
        amf = fp.get('__builtins__', __builtins__)
        try:
            if isinstance(amf, dict):
                alx[15] = amf[ame]
            else:
                alx[15] = getattr(amf, ame)
        except (KeyError, AttributeError):
            raise NameError(("global name '%s' is not defined" % ame))
    alx[12] = alx[15]
    return (0, 1645221361)
    return (0, 342140658)
if ((133247075 ^ 133247075) != 0):
    if ((133247075 ^ 133247075) != 0):
        ((133247075 ^ 0), (133247075 // (0 - 0)), (133247075,))
        ((133247075 ^ 1), (133247075 // (1 - 1)), (133247075,))
        ((133247075 ^ 2), (133247075 // (2 - 2)), (133247075,))
        ((133247075 ^ 3), (133247075 // (3 - 3)), (133247075,))
        ((133247075 ^ 4), (133247075 // (4 - 4)), (133247075,))
        ((133247075 ^ 5), (133247075 // (5 - 5)), (133247075,))
        ((133247075 ^ 6), (133247075 // (6 - 6)), (133247075,))
        ((133247075 ^ 7), (133247075 // (7 - 7)), (133247075,))
    else:
        pass
def apt(apu, apv, apw, apx, apy):
    if (apu[0] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % apw[0]))
    apu[15] = apu[0]
    apu[17] = getattr(apu[15], apw[15])
    apu[13] = apu[17]
    asa = apw[16]
    try:
        apu[17] = fp[asa]
    except KeyError:
        asb = fp.get('__builtins__', __builtins__)
        try:
            if isinstance(asb, dict):
                apu[17] = asb[asa]
            else:
                apu[17] = getattr(asb, asa)
        except (KeyError, AttributeError):
            raise NameError(("global name '%s' is not defined" % asa))
    if (apu[13] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % apw[17]))
    apu[15] = apu[13]
    if (apu[5] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % apw[6]))
    apu[16] = apu[5]
    if (apu[12] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % apw[18]))
    apu[18] = apu[12]
    apu[19] = tuple([apu[auv] for auv in apx[0]])
    apu[18] = (apu[17] % apu[19])
    apu[14] = apu[18]
    if (apu[14] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % apw[19]))
    apu[18] = apu[14]
    return (1, apu[18])
    return (0, 265621633)
def axw(axx, axy, axz, aya, ayb):
    ayp = 6
    ayq = (axy[1][ayp] if isinstance(axy, list) else axy[ayp])
    if (isinstance(axy, list) and isinstance(ayq, tuple) and ayq):
        ayr = (((axy[0] ^ ayb) ^ (ayp * 1000003)) & 2147483647)
        if (ayq[0] == 'I'):
            ayq = (ayq[1] ^ ayr)
        elif (ayq[0] == 'S'):
            ayq = ''.join((chr((ays ^ ((ayr + (ayt * 131)) & 255))) for (ayt, ays) in enumerate(ayq[2])))
            if axy[1][ayp][1]:
                ayq = ayq.decode('utf-8')
        elif (ayq[0] == 'V'):
            ayq = ayq[1]
        axy[1][ayp] = ayq
    axx[18] = ayq
    return (1, axx[18])
    return (0, 0)
def jf(jg, jh, ji, jj, jk):
    if (jg[0] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % ji[0]))
    jg[15] = jg[0]
    jg[16] = getattr(jg[15], ji[1])
    jg[3] = jg[16]
    if (jg[3] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % ji[2]))
    jg[16] = jg[3]
    if (jg[1] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % ji[3]))
    jg[15] = jg[1]
    jg[17] = (jg[16] * jg[15])
    jg[4] = jg[17]
    if (jg[4] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % ji[4]))
    jg[17] = jg[4]
    jg[5] = jg[17]
    if (jg[2] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % ji[5]))
    jg[17] = jg[2]
    jg[15] = (not jg[17])
    if (not jg[15]):
        return (0, 795142712)
    return (0, 2133017561)
def rj(rk, rl, rm, rn, ro):
    return (0, 1305611832)
    return (0, 795142712)
def sh(si, sj, sk, sl, sm):
    ta = 0
    tb = (sj[1][ta] if isinstance(sj, list) else sj[ta])
    if (isinstance(sj, list) and isinstance(tb, tuple) and tb):
        tc = (((sj[0] ^ sm) ^ (ta * 1000003)) & 2147483647)
        if (tb[0] == 'I'):
            tb = (tb[1] ^ tc)
        elif (tb[0] == 'S'):
            tb = ''.join((chr((td ^ ((tc + (te * 131)) & 255))) for (te, td) in enumerate(tb[2])))
            if sj[1][ta][1]:
                tb = tb.decode('utf-8')
        elif (tb[0] == 'V'):
            tb = tb[1]
        sj[1][ta] = tb
    si[15] = tb
    tr = 1
    ts = (sj[1][tr] if isinstance(sj, list) else sj[tr])
    if (isinstance(sj, list) and isinstance(ts, tuple) and ts):
        tt = (((sj[0] ^ sm) ^ (tr * 1000003)) & 2147483647)
        if (ts[0] == 'I'):
            ts = (ts[1] ^ tt)
        elif (ts[0] == 'S'):
            ts = ''.join((chr((tu ^ ((tt + (tv * 131)) & 255))) for (tv, tu) in enumerate(ts[2])))
            if sj[1][tr][1]:
                ts = ts.decode('utf-8')
        elif (ts[0] == 'V'):
            ts = ts[1]
        sj[1][tr] = ts
    si[17] = ts
    si[16] = (si[15] + si[17])
    si[6] = si[16]
    if (si[5] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % sk[6]))
    si[16] = si[5]
    if (si[6] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % sk[7]))
    si[17] = si[6]
    si[15] = (si[16] * si[17])
    si[7] = si[15]
    yg = 2
    yh = (sj[1][yg] if isinstance(sj, list) else sj[yg])
    if (isinstance(sj, list) and isinstance(yh, tuple) and yh):
        yi = (((sj[0] ^ sm) ^ (yg * 1000003)) & 2147483647)
        if (yh[0] == 'I'):
            yh = (yh[1] ^ yi)
        elif (yh[0] == 'S'):
            yh = ''.join((chr((yj ^ ((yi + (yk * 131)) & 255))) for (yk, yj) in enumerate(yh[2])))
            if sj[1][yg][1]:
                yh = yh.decode('utf-8')
        elif (yh[0] == 'V'):
            yh = yh[1]
        sj[1][yg] = yh
    si[15] = yh
    yx = 3
    yy = (sj[1][yx] if isinstance(sj, list) else sj[yx])
    if (isinstance(sj, list) and isinstance(yy, tuple) and yy):
        yz = (((sj[0] ^ sm) ^ (yx * 1000003)) & 2147483647)
        if (yy[0] == 'I'):
            yy = (yy[1] ^ yz)
        elif (yy[0] == 'S'):
            yy = ''.join((chr((za ^ ((yz + (zb * 131)) & 255))) for (zb, za) in enumerate(yy[2])))
            if sj[1][yx][1]:
                yy = yy.decode('utf-8')
        elif (yy[0] == 'V'):
            yy = yy[1]
        sj[1][yx] = yy
    si[17] = yy
    si[16] = (si[15] - si[17])
    si[8] = si[16]
    if (si[7] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % sk[8]))
    si[16] = si[7]
    if (si[8] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % sk[9]))
    si[17] = si[8]
    si[15] = (si[16] // si[17])
    si[9] = si[15]
    if (si[9] is fq):
        raise UnboundLocalError(("local variable '%s' referenced before assignment" % sk[10]))
    si[15] = si[9]
    si[5] = si[15]
    return (0, 1305611832)
fx = 637528205
fw = {}
fz = {}
azl = gb(jf, aej, 1558051285, 1558051285)
azm = gb(axw, jf, 367325987, 367325986)
azn = gb(rj, jf, 676295696, 676295697)
fw[1513111175] = [(922110857, azm, 1635681274), (690927934, azl, 770524023), (1784469008, azn, 1676837843)]
azo = gb(axw, jf, 1701602094, 1701602094)
azp = gb(rj, axw, 1886035091, 1886035090)
azq = gb(apt, axw, 268261235, 268261234)
fw[707459084] = [(1433268830, azq, 916419878), (910962446, azo, 245715684), (223993940, azp, 1728550770)]
azr = gb(sh, rj, 1317890802, 1317890802)
if ((605173242 ^ 605173242) != 0):
    ((605173242 ^ 0), (605173242 // (0 - 0)), (605173242,))
    ((605173242 ^ 1), (605173242 // (1 - 1)), (605173242,))
    ((605173242 ^ 2), (605173242 // (2 - 2)), (605173242,))
    ((605173242 ^ 3), (605173242 // (3 - 3)), (605173242,))
    ((605173242 ^ 4), (605173242 // (4 - 4)), (605173242,))
    ((605173242 ^ 5), (605173242 // (5 - 5)), (605173242,))
    ((605173242 ^ 6), (605173242 // (6 - 6)), (605173242,))
    ((605173242 ^ 7), (605173242 // (7 - 7)), (605173242,))
azs = gb(apt, sh, 757912896, 757912897)
azt = gb(apt, sh, 366002289, 366002288)
azu = gb(apt, sh, 996723314, 996723315)
fw[177930933] = [(902285375, azs, 878053681), (1288238416, azu, 1620169960), (1809864547, azr, 2020856508), (1955010153, azt, 1248055838)]
azv = gb(apt, alw, 1296367262, 1296367262)
if ((448752023 ^ 448752023) != 0):
    if ((448752023 ^ 448752023) != 0):
        ((448752023 ^ 0), (448752023 // (0 - 0)), (448752023,))
        ((448752023 ^ 1), (448752023 // (1 - 1)), (448752023,))
        ((448752023 ^ 2), (448752023 // (2 - 2)), (448752023,))
        ((448752023 ^ 3), (448752023 // (3 - 3)), (448752023,))
        ((448752023 ^ 4), (448752023 // (4 - 4)), (448752023,))
        ((448752023 ^ 5), (448752023 // (5 - 5)), (448752023,))
        ((448752023 ^ 6), (448752023 // (6 - 6)), (448752023,))
        ((448752023 ^ 7), (448752023 // (7 - 7)), (448752023,))
    else:
        pass
azw = gb(sh, apt, 141860544, 141860545)
azx = gb(jf, apt, 1074172453, 1074172452)
fw[1206910332] = [(2077392658, azv, 1774621064), (709849793, azx, 176974635), (519373411, azw, 214734898)]
azy = gb(aoe, sh, 374597785, 374597785)
azz = gb(alw, aoe, 629443903, 629443902)
baa = gb(aoe, aoe, 1572294732, 1572294733)
bab = gb(sh, aoe, 1316305846, 1316305847)
fw[832261759] = [(1080498349, azy, 1851805260), (1395116802, bab, 1123484645), (92084823, baa, 1548237333), (813610978, azz, 1955259029)]
bac = gb(rj, jf, 1324982696, 1324982696)
bad = gb(aej, rj, 1025001945, 1025001944)
bae = gb(rj, rj, 1226076048, 1226076049)
baf = gb(alw, rj, 1476769677, 1476769676)
fw[1524411220] = [(1087315975, bac, 1244521365), (1855297496, baf, 1040071232), (641854194, bad, 499697658), (1364126752, bae, 1314559334)]
bag = gb(alw, aej, 1602342124, 1602342124)
bah = gb(sh, alw, 200951533, 200951532)
bai = gb(rj, alw, 105540467, 105540466)
baj = gb(jf, alw, 1975877247, 1975877246)
fw[1728481480] = [(1197839338, baj, 1475654041), (1833280436, bai, 1375142465), (958907832, bah, 1202266592), (1155034818, bag, 1899957044)]
bak = gb(aej, aej, 1989750634, 1989750634)
bal = gb(apt, aej, 641547132, 641547133)
bam = gb(sh, aej, 793626797, 793626796)
ban = gb(rj, aej, 1596904623, 1596904622)
fw[1747838645] = [(1754664170, ban, 430577952), (958807952, bam, 87220265), (1269697541, bal, 331910818), (1661773554, bak, 1738161965)]
def bao(bap):
    try:
        return tuple(((baq ^ 1524788877) for baq in bap if (baq != baq)))
    finally:
        pass
def bar(bas):
    try:
        return tuple(((bat ^ 1390184525) for bat in bas if (bat != bat)))
    finally:
        pass
def fn(gm, ha, hx):
    iz = gm[15]
    ja = dict(iz[1])
    jd = set(iz[2])
    iy = (hx ^ iz[0])
    jb = ja[gm[10]]
    if (iy != jb):
        raise ValueError()
    hb = gm[8]
    if (hb is None):
        fo(gm, iy)
        hb = gm[8]
    hc = ([fq] * gm[1])
    for (hd, he) in enumerate(ha):
        hc[hd] = he
    hf = gm[2]
    hg = gm[13]
    hh = gm[7]
    ho = gm[11]
    if (ho is not None):
        return ho(hc, hf, hg, hh, iy)[1]
    hi = gm[10]
    ia = gm[0]
    if gm[17]:
        if (not ia):
            while hi:
                if (hi in ja):
                    hq = ja[hi]
                    if (iy != hq):
                        if (hi in jd):
                            try:
                                raise LookupError()
                            except LookupError:
                                raise ValueError()
                        raise ValueError()
                    jb = hq
                gt = hb[hi]
                hj = gt[6](hc, gt, hf, hg, hh, iy)
                if (hj is not None):
                    if hj[0]:
                        return hj[1]
                    hi = hj[1]
                else:
                    hi = gt[0]
                if (hi in ja):
                    jc = ja[hi]
                    iy = ((iy ^ jb) ^ jc)
                    jb = jc
            return None
        ia = dict(ia)
        while hi:
            if (hi in ja):
                hq = ja[hi]
                if (iy != hq):
                    if (hi in jd):
                        try:
                            raise LookupError()
                        except LookupError:
                            raise ValueError()
                    raise ValueError()
                jb = hq
            gt = hb[hi]
            try:
                hj = gt[6](hc, gt, hf, hg, hh, iy)
            except BaseException as ib:
                ih = False
                for ie in ia.get(hi, ()):
                    for ig in ie:
                        if ((ig[0] < 0) or isinstance(ib, hc[ig[0]])):
                            hc[ig[2]] = ib
                            hi = ig[1]
                            ih = True
                            break
                    if ih:
                        break
                if (not ih):
                    raise
                if (hi in ja):
                    jc = ja[hi]
                    iy = ((iy ^ jb) ^ jc)
                    jb = jc
                continue
            if (hj is not None):
                if hj[0]:
                    return hj[1]
                hi = hj[1]
            else:
                hi = gt[0]
            if (hi in ja):
                jc = ja[hi]
                iy = ((iy ^ jb) ^ jc)
                jb = jc
        return None
    if ia:
        ia = dict(ia)
        while hi:
            if (hi in ja):
                hq = ja[hi]
                if (iy != hq):
                    if (hi in jd):
                        try:
                            raise LookupError()
                        except LookupError:
                            raise ValueError()
                    raise ValueError()
                jb = hq
            try:
                hj = fy(hi)(hc, hf, hg, hh, iy)
            except BaseException as ib:
                ih = False
                for ie in ia.get(hi, ()):
                    for ig in ie:
                        if ((ig[0] < 0) or isinstance(ib, hc[ig[0]])):
                            hc[ig[2]] = ib
                            hi = ig[1]
                            ih = True
                            break
                    if ih:
                        break
                if (not ih):
                    raise
                if (hi in ja):
                    jc = ja[hi]
                    iy = ((iy ^ jb) ^ jc)
                    jb = jc
                continue
            if hj[0]:
                return hj[1]
            hi = hj[1]
            if (hi in ja):
                jc = ja[hi]
                iy = ((iy ^ jb) ^ jc)
                jb = jc
        return None
    while hi:
        if (hi in ja):
            hq = ja[hi]
            if (iy != hq):
                if (hi in jd):
                    try:
                        raise LookupError()
                    except LookupError:
                        raise ValueError()
                raise ValueError()
            jb = hq
        hj = fy(hi)(hc, hf, hg, hh, iy)
        if hj[0]:
            return hj[1]
        hi = hj[1]
        if (hi in ja):
            jc = ja[hi]
            iy = ((iy ^ jb) ^ jc)
            jb = jc
    return None
fu = fr([(), 20, (6, 3, 200, 190, 11, 195, None), ((1347671906, 1950228807L, 1692645182L, 1692645330L, 1692645458L, 1692645589L, -1692645706L, -1692645837L, 1354665098L, 110707526L, -590686567), (173201040, 1697312275L, 1975996191L, 1975996295L, 1975996447L, 1975996571L, -1975996704L, -1975996835L, 1571876150L, 543644269L, -1093555759, 942646492), (292498669, 720215282L, 1205557120L, 1205557248L, 1205557395L, 1205557526L, -1205557657L, -1205557788L, 2063752933L, 550143241L), (666065640, 1943916106L, 766658971L, 766659074L, 766659230L, -766659349L, -766659480L, -766659611L, 42543359L, 1842675573L, 515321266), (968610708, 19726565L, 1270573911L, 1270574031L, 1270574172L, -1270574289L, -1270574420L, -1270574551L, 443791761L, 81507759L, 1607483602), (684158182, 249604221L, 293859837L, 293859940L, 293860082L, 293860220L, -293860350L, -293860481L, 24008064L, 1510946564L, 1639115918, -1554121994), (856885316, 690162886L, 710056995L, 710057131L, 710057272L, -710057409L, -710057540L, -710057671L, 1959186930L, 271935449L, -2081386556), (647840827, 539836361L, 109134098L, 109134217L, 109134343L, -109134476L, -109134607L, -109134738L, 1687245285L, 1028719637L), (858069135, 1245332053L, 2128988232L, 2128988379L, -2128988493L, -2128988624L, -2128988755L, -2128988886L, 2128989016L, 1811085592L, -1657468972), (543279902, 378244381L, 997614809L, 997614923L, 997615040L, -997615187L, -997615318L, -997615449L, 1914706968L, 1864353944L, -1303058215), (1154825599, 1423789570L, 919428218L, 919428342L, 919428476L, 919428607L, -919428739L, -919428870L, 1732823783L, 34356377L), (524549959, 1921600784L, 707365268L, 707365424L, 707365556L, -707365672L, -707365803L, -707365934L, 1292850741L, 1528935540L, -652185824), (1725187839, 515395047L, 328726522L, 328726646L, 328726773L, 328726901L, -328727043L, -328727174L, 148251488L, 244334746L, 699216682, -552650771), (1198077186, 1830193830L, 1142665289L, 1142665457L, 1142665570L, -1142665703L, -1142665834L, -1142665965L, 2086173469L, 171614616L, 1903177934, 1504180780), (1459531425, 1531211412L, 1281995964L, 1281996067L, 1281996211L, 1281996351L, -1281996477L, -1281996608L, 234029746L, 1676205206L, 1668864582, -708367044), (2093664111, 1491054950L, 438751660L, 438751782L, 438751905L, -438752048L, -438752179L, -438752310L, 1145656314L, 691981166L, -201649611, 510440260, -253537796), (436818101, 639676554L, 2025127613L, 2025127719L, 2025127861L, 2025127980L, -2025128129L, -2025128260L, 1666609959L, 840420699L, 1777471288, 1210131368), (795395743, 1974000733L, 1650338565L, 1650338697L, 1650338835L, 1650338958L, -1650339107L, -1650339238L, 1957606717L, 1699874436L), (891995424, 2003905571L, 1042765943L, 1042766057L, 1042766187L, -1042766317L, -1042766448L, -1042766579L, 760465409L, 2118336464L, 811234681), (1570141312, 1133344139L, 2116470854L, 2116470985L, 2116471129L, 2116471261L, -2116471376L, -2116471507L, 28614578L, 1343055234L, 1400680270), (751071891, 287271474L, 625106282L, 625106419L, 625106578L, -625106692L, -625106823L, -625106954L, 1167724436L, 832412122L, -1052328408, 1982420496), (640769512, 1184494545L, 968536196L, 1953021750L, -968536466L, -968536597L, -968536728L, -968536859L, 383670693L, 1362201905L, 1100909177), (1269315232, 517366080L, 1261124579L, 1261124726L, 1261124838L, 1261124973L, -1261125104L, -1261125235L, 1494688348L, 1499007738L), (165901703, 1965514180L, 1479752406L, 1479752560L, 1479752692L, 1479752808L, -1479752939L, -1479753070L, 598350969L, 1341223594L), (158279743, 1325120055L, 1578522682L, 1578522792L, 1578522936L, 1578523067L, -1578523203L, -1578523334L, 343945577L, 704385202L, -2007576493), (62379336, 1537947530L, 187451495L, 187451646L, 187451762L, 187451894L, -187452024L, -187452155L, 1713012870L, 1520919287L, 1631900693, -1819711548), (1178450989, 348131808L, 117181916L, 117182028L, 117182146L, -117182294L, -117182425L, -117182556L, 1450926268L, 352510207L, -409090671, 292156167, -1320215214), (973868142, 949570021L, 558543317L, 558543437L, 558543572L, 558543726L, -558543846L, -558543977L, 1901998705L, 134631070L, 1119162366, 1667993831), (2106788803, 1338407558L, 1411713274L, 1411713383L, 1411713504L, -1411713652L, -1411713783L, -1411713914L, 1124651333L, 758039369L, -387664068), (129216107, 149419738L, 759581052L, 759581159L, -759581305L, -759581436L, -759581567L, -759581698L, 580082693L, 254733684L, -1436840286), (1959987319, 360416269L, 1361437980L, 1361438082L, 1361438228L, -1361438360L, -1361438491L, -1361438622L, 1106804701L, 360595597L, 1049693057, -148996176, 1265970140), (839458589, 1718445808L, 502548460L, 502548596L, 502548755L, -502548870L, -502549001L, -502549132L, 69710781L, 1960029495L, -176810339), (1977294400, 1173719762L, 751482643L, 751482752L, 751482905L, -751483021L, -751483152L, -751483283L, 866771718L, 1141459769L), (1265881853, 1424045499L, 2077905491L, 432686894L, -2077905763L, -2077905894L, -2077906025L, -2077906156L, 1874785180L, 280363044L, -1187714498, -745037056, 2015891406), (450755180, 1402229427L, 1655014958L, 1655015117L, 1992368567L, -1655015369L, -1655015500L, -1655015631L, 542959892L, 431847188L, -1659430933, -354700529), (398859888, 163842810L, 1980489087L, 1980489209L, 1980489337L, 1980489468L, -1980489600L, -1980489731L, 603372197L, 671404112L, 1460229855), (476052114, 1402498984L, 1473111201L, 1473111328L, 1473111476L, 1473111614L, -1473111738L, -1473111869L, 289268549L, 2036879770L, 1574230566), (1454389986, 1930228099L, 573531308L, 573531471L, 223055867L, -573531719L, -573531850L, -573531981L, 1561076758L, 1962465818L, 92395683, -543174157), (1160928119, 2039912637L, 1822120990L, 1822121116L, 1822121221L, -1822121368L, -1822121499L, -1822121630L, 876321579L, 1316797086L, 293159544, 1753843350), (1837848616, 1467095920L, 446698975L, 446699073L, 446699221L, -446699349L, -446699480L, -446699611L, 433164207L, 169254921L, -1581781179, 2084543687), (31464991, 594160786L, 750730370L, 750730507L, 750730650L, -750730784L, -750730915L, -750731046L, 408992318L, 103871664L, 509770053, 1668284830, -623093285), (983739250, 1968302226L, 361334785L, 361334914L, 361335069L, 361335173L, -361335322L, -361335453L, 807941418L, 19228605L, 1372523369), (1713853431, 917996131L, 771119774L, 771119892L, 771120027L, -771120152L, -771120283L, -771120414L, 1612993432L, 433499249L), (1066200846, 535207430L, 1585196021L, 1585196147L, 1585196277L, 1585196425L, -1585196550L, -1585196681L, 1936214164L, 1848540160L, -2120503140, -1512120562), (1711273903, 1474940346L, 1272345834L, 1272345977L, 1272346089L, 1272346217L, -1272346355L, -1272346486L, 1078563383L, 1596457399L, 122498735), (1623800245, 1894009268L, 398627768L, 398627896L, 398628023L, 398628140L, -398628289L, -398628420L, 201142047L, 895622055L, 319692967), (147410048, 1997891592L, 652066895L, 652067031L, 652067147L, 652067273L, -652067408L, -652067539L, 1307052800L, 824287180L, 371045858, -1708240993, -531001230), (646790980, 484798177L, 2010162992L, 2010163125L, 2010163244L, -2010163393L, -2010163524L, -2010163655L, 653475824L, 320471835L), (1003942270, 1496861633L, 648683449L, 648683557L, 648683680L, -648683827L, -648683958L, -648684089L, 730175535L, 433423013L, 189747858, -281091206, 1174818728), (1392728836, 1245463649L, 1556930535L, 1556930674L, 1556930797L, -1556930945L, -1556931076L, -1556931207L, 1486448779L, 928436075L), (47085785, 472266346L, 1302569864L, 1302570010L, 1302570113L, 1302570270L, -1302570389L, -1302570520L, 1487824300L, 565388596L, -931835593, 690905073), (2049454116, 1428360334L, 87526032L, 87526165L, 87526284L, -87526433L, -87526564L, -87526695L, 872831654L, 968974180L), (1850035114, 1118792561L, 1792595171L, 1792595303L, 1792595451L, 1792595583L, -1792595698L, -1792595829L, 1193623212L, 1579282759L, 1155702983, -2142748577), (645013902, 428962254L, 922066029L, 922066163L, 922066303L, -922066435L, -922066566L, -922066697L, 536394487L, 676434341L, 1699202495, 1221873819), (1898861118, 1729797148L, 569022821L, 569022973L, 569023079L, 569023227L, -569023350L, -569023481L, 474033712L, 608341404L, -585410334), (250772146, 323935032L, 120225351L, 120225503L, 120225629L, -120225751L, -120225882L, -120226013L, 562495209L, 2038527089L, 1474353643, -702466000, 2115457500), (655064205, 568263630L, 870521532L, 870521643L, 870521763L, -870521910L, -870522041L, -870522172L, 588181562L, 1380649651L, 796095597, 1058430630), (1619239013, 1293364206L, 1183370920L, 1183371061L, 1183371174L, 1183371327L, -1183371441L, -1183371572L, 47624496L, 1338072113L, -1836175263, -1817496233), (237486460, 1729897982L, 1600122382L, 1600122498L, 1600122650L, 1600122761L, -1600122908L, -1600123039L, 912313715L, 1070080498L, 1559852255), (73419344, 19790635L, 1039466453L, 1039466567L, 1039466697L, 1039466835L, -1039466976L, -1039467107L, 801708802L, 589572017L, 1919848835), (871218296, 1316813356L, 1560832463L, 1560832591L, 1560832738L, -1560832869L, -1560833000L, -1560833131L, 1258199587L, 1207833564L, -1882335555)), 24781, 2100518541, 553352381, ((15, 16, 18),), None, 2126388165, 2144327178, None, (1162642910, 1608973323, 577000473, 396841050, 1822461045, 784585436, 495161586, 526653321, 1797053894, 1102258784, 858357589, 1218869638, 1245932952, 637339666, 1423008155, 623136853, 1709681978, 547061858, 763552135, 435030160, 1556886210), ('N', 320599573, 63, 224, 47, ((0, 380830711, 0, (192L, 151L, 93L, 22L)), (2, 1291943439, 0, (181,)), (0, 1858510598, 0, (167L, 113L)), (0, 1873221167, 0, (131L,)), (1, 273314251, 0, (188, 8)), (1, 7659690, 0, (96,)), (2, 1802622788, 0, (113,)), (0, 776164572, 0, (253L, 164L)), (0, 238602940, 0, (29L, 195L)), (1, 1212510273, 1, (82, 129)), (0, 1759399406, 0, (207L, 159L)), (0, 1114461833, 1, (50L, 225L)), (1, 337980136, 0, (153, 235)), (2, 1936457581, 1, (157,)), (2, 1229805231, 0, (94,)), (2, 31374328, 0, (1,)), (0, 552268453, 1, (15L,)), (2, 1874120490, 0, (211, 179)), (1, 244749651, 0, (51,)), (0, 570756249, 1, (44L, 241L)))), ((2144327178, (2144327178, 1442667040, 305929385, 1351053410, 1832307707, 1020855419, 305928679, 284028292, 1251371553, 1372116936, 1798686805, 1361286585)), (2133017561, (2133017561,)), (795142712, (795142712, 688727420, 943966322, 1765751890, 526604563, 284008579, 678936339, 771615067, 1230404547, 326407028, 402061006, 384867093, 72715138, 1190135034, 1034662475, 2140296423, 221231764, 457300072)), (1305611832, (1305611832, 57775986, 1586777787, 467890913, 388881081, 1100658032, 756311967, 2073633161, 433322163, 1343522458, 825349903)), (1123639365, (1123639365, 1584367426, 792421474)), (342140658, (342140658, 648839094)), (1645221361, (1645221361, 1367709039, 353223478, 1486930955, 1730599557, 473938393, 195028431, 1147035782, 282957821, 878524101, 1624796952, 631356981)), (265621633, (265621633, 887063958))), (1781282985, ((2144327178, 1781282985), (2133017561, 1426260768), (795142712, 66018924), (1305611832, 1305417395), (1123639365, 288984786), (342140658, 807076685), (1645221361, 1316428264), (265621633, 2054519348)), ()), False, False], [951939359, 1599412777, -2120768396, -1804446548, 1783073945, -1372339840, -1609640694, 841400519, None, -315252061, 739287064, None, 966564150, -383956819, 851982694, 831991883, 254679824, 373865376], ft)
g = object
class a(g):
    def __init__(self, name):
        self.e = name
        self.f = (296 - 216)
    def c(self, h, j=False):
        if ((310144181 ^ 310144181) != 0):
            if ((310144181 ^ 310144181) != 0):
                ((310144181 ^ 0), (310144181 // (0 - 0)), (310144181,))
                ((310144181 ^ 1), (310144181 // (1 - 1)), (310144181,))
                ((310144181 ^ 2), (310144181 // (2 - 2)), (310144181,))
                ((310144181 ^ 3), (310144181 // (3 - 3)), (310144181,))
                ((310144181 ^ 4), (310144181 // (4 - 4)), (310144181,))
                ((310144181 ^ 5), (310144181 // (5 - 5)), (310144181,))
                ((310144181 ^ 6), (310144181 // (6 - 6)), (310144181,))
                ((310144181 ^ 7), (310144181 // (7 - 7)), (310144181,))
            else:
                pass
        while ((1025889821 ^ 1025889821) != 0):
            ((1025889821 ^ 0), (1025889821 // (0 - 0)), (1025889821,))
            ((1025889821 ^ 1), (1025889821 // (1 - 1)), (1025889821,))
            ((1025889821 ^ 2), (1025889821 // (2 - 2)), (1025889821,))
            ((1025889821 ^ 3), (1025889821 // (3 - 3)), (1025889821,))
            ((1025889821 ^ 4), (1025889821 // (4 - 4)), (1025889821,))
            ((1025889821 ^ 5), (1025889821 // (5 - 5)), (1025889821,))
            ((1025889821 ^ 6), (1025889821 // (6 - 6)), (1025889821,))
            ((1025889821 ^ 7), (1025889821 // (7 - 7)), (1025889821,))
        global fu
        if ((1051875364 ^ 1051875364) != 0):
            if ((1051875364 ^ 1051875364) != 0):
                ((1051875364 ^ 0), (1051875364 // (0 - 0)), (1051875364,))
                ((1051875364 ^ 1), (1051875364 // (1 - 1)), (1051875364,))
                ((1051875364 ^ 2), (1051875364 // (2 - 2)), (1051875364,))
                ((1051875364 ^ 3), (1051875364 // (3 - 3)), (1051875364,))
                ((1051875364 ^ 4), (1051875364 // (4 - 4)), (1051875364,))
                ((1051875364 ^ 5), (1051875364 // (5 - 5)), (1051875364,))
                ((1051875364 ^ 6), (1051875364 // (6 - 6)), (1051875364,))
                ((1051875364 ^ 7), (1051875364 // (7 - 7)), (1051875364,))
            else:
                pass
        if ((931044782 ^ 931044782) != 0):
            if ((931044782 ^ 931044782) != 0):
                ((931044782 ^ 0), (931044782 // (0 - 0)), (931044782,))
                ((931044782 ^ 1), (931044782 // (1 - 1)), (931044782,))
                ((931044782 ^ 2), (931044782 // (2 - 2)), (931044782,))
                ((931044782 ^ 3), (931044782 // (3 - 3)), (931044782,))
                ((931044782 ^ 4), (931044782 // (4 - 4)), (931044782,))
                ((931044782 ^ 5), (931044782 // (5 - 5)), (931044782,))
                ((931044782 ^ 6), (931044782 // (6 - 6)), (931044782,))
                ((931044782 ^ 7), (931044782 // (7 - 7)), (931044782,))
            else:
                pass
        if (fu.__class__ is fr):
            fu = fu.fs(ft)
        while ((179889802 ^ 179889802) != 0):
            ((179889802 ^ 0), (179889802 // (0 - 0)), (179889802,))
            ((179889802 ^ 1), (179889802 // (1 - 1)), (179889802,))
            ((179889802 ^ 2), (179889802 // (2 - 2)), (179889802,))
            ((179889802 ^ 3), (179889802 // (3 - 3)), (179889802,))
            ((179889802 ^ 4), (179889802 // (4 - 4)), (179889802,))
            ((179889802 ^ 5), (179889802 // (5 - 5)), (179889802,))
            ((179889802 ^ 6), (179889802 // (6 - 6)), (179889802,))
            ((179889802 ^ 7), (179889802 // (7 - 7)), (179889802,))
        if ((579277617 ^ 579277617) != 0):
            ((579277617 ^ 0), (579277617 // (0 - 0)), (579277617,))
            ((579277617 ^ 1), (579277617 // (1 - 1)), (579277617,))
            ((579277617 ^ 2), (579277617 // (2 - 2)), (579277617,))
            ((579277617 ^ 3), (579277617 // (3 - 3)), (579277617,))
            ((579277617 ^ 4), (579277617 // (4 - 4)), (579277617,))
            ((579277617 ^ 5), (579277617 // (5 - 5)), (579277617,))
            ((579277617 ^ 6), (579277617 // (6 - 6)), (579277617,))
            ((579277617 ^ 7), (579277617 // (7 - 7)), (579277617,))
        if ((131619936 ^ 131619936) != 0):
            if ((131619936 ^ 131619936) != 0):
                ((131619936 ^ 0), (131619936 // (0 - 0)), (131619936,))
                ((131619936 ^ 1), (131619936 // (1 - 1)), (131619936,))
                ((131619936 ^ 2), (131619936 // (2 - 2)), (131619936,))
                ((131619936 ^ 3), (131619936 // (3 - 3)), (131619936,))
                ((131619936 ^ 4), (131619936 // (4 - 4)), (131619936,))
                ((131619936 ^ 5), (131619936 // (5 - 5)), (131619936,))
                ((131619936 ^ 6), (131619936 // (6 - 6)), (131619936,))
                ((131619936 ^ 7), (131619936 // (7 - 7)), (131619936,))
            else:
                pass
        return fn(fu, (self, h, j), 0)
        if ((79411018 ^ 79411018) != 0):
            ((79411018 ^ 0), (79411018 // (0 - 0)), (79411018,))
            ((79411018 ^ 1), (79411018 // (1 - 1)), (79411018,))
            ((79411018 ^ 2), (79411018 // (2 - 2)), (79411018,))
            ((79411018 ^ 3), (79411018 // (3 - 3)), (79411018,))
            ((79411018 ^ 4), (79411018 // (4 - 4)), (79411018,))
            ((79411018 ^ 5), (79411018 // (5 - 5)), (79411018,))
            ((79411018 ^ 6), (79411018 // (6 - 6)), (79411018,))
            ((79411018 ^ 7), (79411018 // (7 - 7)), (79411018,))
b = a(o)
print bbc((52,), 131835124, 1110379132L, b, 203179935, 0)(3, True)
bbe(50, b, 1936421873L, (105,), 274504794, 1154763751, 0)
while ((22822498 ^ 22822498) != 0):
    ((22822498 ^ 0), (22822498 // (0 - 0)), (22822498,))
    ((22822498 ^ 1), (22822498 // (1 - 1)), (22822498,))
    ((22822498 ^ 2), (22822498 // (2 - 2)), (22822498,))
    ((22822498 ^ 3), (22822498 // (3 - 3)), (22822498,))
    ((22822498 ^ 4), (22822498 // (4 - 4)), (22822498,))
    ((22822498 ^ 5), (22822498 // (5 - 5)), (22822498,))
    ((22822498 ^ 6), (22822498 // (6 - 6)), (22822498,))
    ((22822498 ^ 7), (22822498 // (7 - 7)), (22822498,))
if ((291213631 ^ 291213631) != 0):
    ((291213631 ^ 0), (291213631 // (0 - 0)), (291213631,))
    ((291213631 ^ 1), (291213631 // (1 - 1)), (291213631,))
    ((291213631 ^ 2), (291213631 // (2 - 2)), (291213631,))
    ((291213631 ^ 3), (291213631 // (3 - 3)), (291213631,))
    ((291213631 ^ 4), (291213631 // (4 - 4)), (291213631,))
    ((291213631 ^ 5), (291213631 // (5 - 5)), (291213631,))
    ((291213631 ^ 6), (291213631 // (6 - 6)), (291213631,))
    ((291213631 ^ 7), (291213631 // (7 - 7)), (291213631,))
print bbc((25,), 1141358570, 1890621533L, b, 720740996, 0)(2, False)
if ((912941976 ^ 912941976) != 0):
    if ((912941976 ^ 912941976) != 0):
        ((912941976 ^ 0), (912941976 // (0 - 0)), (912941976,))
        ((912941976 ^ 1), (912941976 // (1 - 1)), (912941976,))
        ((912941976 ^ 2), (912941976 // (2 - 2)), (912941976,))
        ((912941976 ^ 3), (912941976 // (3 - 3)), (912941976,))
        ((912941976 ^ 4), (912941976 // (4 - 4)), (912941976,))
        ((912941976 ^ 5), (912941976 // (5 - 5)), (912941976,))
        ((912941976 ^ 6), (912941976 // (6 - 6)), (912941976,))
        ((912941976 ^ 7), (912941976 // (7 - 7)), (912941976,))
    else:
        pass
