'use strict';
'require baseclass';

// ISO/IEC 18004 QR Code encoder (Byte mode, EC Level L, Versions 1..40).
// [totalDataCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data]
var EC_L_TABLE = [
	null,
	[19, 7, 1, 19, 0, 0],
	[34, 10, 1, 34, 0, 0],
	[55, 15, 1, 55, 0, 0],
	[80, 20, 1, 80, 0, 0],
	[108, 26, 1, 108, 0, 0],
	[136, 18, 2, 68, 0, 0],
	[156, 20, 2, 78, 0, 0],
	[194, 24, 2, 97, 0, 0],
	[232, 30, 2, 116, 0, 0],
	[274, 18, 2, 68, 2, 69],
	[324, 20, 4, 81, 0, 0],
	[370, 24, 2, 92, 2, 93],
	[428, 26, 4, 107, 0, 0],
	[461, 30, 3, 115, 1, 116],
	[523, 22, 5, 87, 1, 88],
	[589, 24, 5, 98, 1, 99],
	[647, 28, 1, 107, 5, 108],
	[721, 30, 5, 120, 1, 121],
	[795, 28, 3, 113, 4, 114],
	[861, 28, 3, 107, 5, 108],
	[932, 28, 4, 116, 4, 117],
	[1006, 28, 2, 111, 7, 112],
	[1094, 30, 4, 121, 5, 122],
	[1174, 30, 6, 117, 4, 118],
	[1276, 26, 8, 106, 4, 107],
	[1370, 28, 10, 114, 2, 115],
	[1468, 30, 8, 122, 4, 123],
	[1531, 30, 3, 117, 10, 118],
	[1631, 30, 7, 116, 7, 117],
	[1735, 30, 5, 115, 10, 116],
	[1843, 30, 13, 115, 3, 116],
	[1955, 30, 17, 115, 0, 0],
	[2071, 30, 17, 115, 1, 116],
	[2191, 30, 13, 115, 6, 116],
	[2306, 30, 12, 121, 7, 122],
	[2434, 30, 6, 121, 14, 122],
	[2566, 30, 17, 122, 4, 123],
	[2702, 30, 4, 122, 18, 123],
	[2812, 30, 20, 117, 4, 118],
	[2956, 30, 19, 118, 6, 119]
];

var GF_EXP = new Uint8Array(512);
var GF_LOG = new Uint8Array(256);
(function initGf() {
	var x = 1;
	for (var i = 0; i < 255; i++) {
		GF_EXP[i] = x;
		GF_LOG[x] = i;
		x <<= 1;
		if (x & 0x100) x ^= 0x11d;
	}
	for (var j = 255; j < 512; j++) {
		GF_EXP[j] = GF_EXP[j - 255];
	}
})();

function gfMul(a, b) {
	if (a === 0 || b === 0) return 0;
	return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree) {
	var poly = [1];
	for (var i = 0; i < degree; i++) {
		var next = new Array(poly.length + 1).fill(0);
		var factor = GF_EXP[i];
		for (var j = 0; j < poly.length; j++) {
			next[j] ^= poly[j];
			next[j + 1] ^= gfMul(poly[j], factor);
		}
		poly = next;
	}
	return poly;
}

function rsComputeEc(data, ecCount) {
	var gen = rsGenerator(ecCount);
	var buf = new Uint8Array(data.length + ecCount);
	buf.set(data);
	for (var i = 0; i < data.length; i++) {
		var coef = buf[i];
		if (coef !== 0) {
			for (var j = 0; j < gen.length; j++) {
				buf[i + j] ^= gfMul(gen[j], coef);
			}
		}
	}
	return buf.slice(data.length);
}

function alignmentPositions(version) {
	if (version === 1) return [];
	var count = Math.floor(version / 7) + 2;
	var size = version * 4 + 17;
	var step = version === 32 ? 26 : Math.ceil((size - 13) / (count - 1) / 2) * 2;
	var pos = [6];
	for (var p = size - 7; pos.length < count; p -= step) {
		pos.splice(1, 0, p);
	}
	return pos;
}

function utf8Bytes(str) {
	if (typeof TextEncoder !== 'undefined') {
		return new TextEncoder().encode(str);
	}
	var out = [];
	for (var i = 0; i < str.length; i++) {
		out.push(str.charCodeAt(i) & 0xff);
	}
	return new Uint8Array(out);
}

function chooseVersion(byteLen) {
	for (var v = 1; v <= 40; v++) {
		var charCountBits = v < 10 ? 8 : 16;
		var capBits = EC_L_TABLE[v][0] * 8;
		if (4 + charCountBits + byteLen * 8 <= capBits) {
			return v;
		}
	}
	throw new Error('Data too long for QR code');
}

function buildCodewords(bytes, version) {
	var spec = EC_L_TABLE[version];
	var totalData = spec[0];
	var ecPerBlock = spec[1];
	var g1Blocks = spec[2];
	var g1Data = spec[3];
	var g2Blocks = spec[4];
	var g2Data = spec[5];

	var bits = [];
	function pushBits(val, len) {
		for (var i = len - 1; i >= 0; i--) {
			bits.push((val >>> i) & 1);
		}
	}

	pushBits(0x4, 4); // Byte mode
	pushBits(bytes.length, version < 10 ? 8 : 16);
	for (var i = 0; i < bytes.length; i++) {
		pushBits(bytes[i], 8);
	}
	var capBits = totalData * 8;
	var term = Math.min(4, capBits - bits.length);
	pushBits(0, term);
	while (bits.length % 8 !== 0) bits.push(0);

	var padBytes = [0xec, 0x11];
	var padIdx = 0;
	while (bits.length < capBits) {
		pushBits(padBytes[padIdx % 2], 8);
		padIdx++;
	}

	var data = new Uint8Array(totalData);
	for (var b = 0; b < totalData; b++) {
		var byteVal = 0;
		for (var k = 0; k < 8; k++) {
			byteVal = (byteVal << 1) | bits[b * 8 + k];
		}
		data[b] = byteVal;
	}

	var dataBlocks = [];
	var ecBlocks = [];
	var offset = 0;
	for (var b1 = 0; b1 < g1Blocks; b1++) {
		var blk1 = data.slice(offset, offset + g1Data);
		offset += g1Data;
		dataBlocks.push(blk1);
		ecBlocks.push(rsComputeEc(blk1, ecPerBlock));
	}
	for (var b2 = 0; b2 < g2Blocks; b2++) {
		var blk2 = data.slice(offset, offset + g2Data);
		offset += g2Data;
		dataBlocks.push(blk2);
		ecBlocks.push(rsComputeEc(blk2, ecPerBlock));
	}

	var result = [];
	var maxDataLen = Math.max(g1Data, g2Data);
	for (var d = 0; d < maxDataLen; d++) {
		for (var db = 0; db < dataBlocks.length; db++) {
			if (d < dataBlocks[db].length) result.push(dataBlocks[db][d]);
		}
	}
	for (var e = 0; e < ecPerBlock; e++) {
		for (var eb = 0; eb < ecBlocks.length; eb++) {
			result.push(ecBlocks[eb][e]);
		}
	}
	return new Uint8Array(result);
}

function makeMatrix(version) {
	var size = version * 4 + 17;
	var modules = [];
	var isFunc = [];
	for (var r = 0; r < size; r++) {
		modules.push(new Uint8Array(size));
		isFunc.push(new Uint8Array(size));
	}

	function setFunc(r, c, val) {
		if (r >= 0 && r < size && c >= 0 && c < size) {
			modules[r][c] = val ? 1 : 0;
			isFunc[r][c] = 1;
		}
	}

	function drawFinder(r0, c0) {
		for (var dr = -1; dr <= 7; dr++) {
			for (var dc = -1; dc <= 7; dc++) {
				var dark = false;
				if (dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6) {
					var dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
					dark = dist !== 2;
				}
				setFunc(r0 + dr, c0 + dc, dark);
			}
		}
	}

	drawFinder(0, 0);
	drawFinder(0, size - 7);
	drawFinder(size - 7, 0);

	for (var i = 8; i < size - 8; i++) {
		setFunc(6, i, i % 2 === 0);
		setFunc(i, 6, i % 2 === 0);
	}
	setFunc(size - 8, 8, 1); // Dark module

	var align = alignmentPositions(version);
	for (var ai = 0; ai < align.length; ai++) {
		for (var aj = 0; aj < align.length; aj++) {
			if ((ai === 0 && aj === 0) ||
				(ai === 0 && aj === align.length - 1) ||
				(ai === align.length - 1 && aj === 0)) {
				continue;
			}
			for (var dr = -2; dr <= 2; dr++) {
				for (var dc = -2; dc <= 2; dc++) {
					var d = Math.max(Math.abs(dr), Math.abs(dc));
					setFunc(align[ai] + dr, align[aj] + dc, d !== 1);
				}
			}
		}
	}

	// Reserve format info
	for (var f = 0; f <= 8; f++) {
		if (f !== 6) {
			setFunc(8, f, 0);
			setFunc(f, 8, 0);
		}
	}
	for (var f2 = 0; f2 < 8; f2++) {
		setFunc(8, size - 1 - f2, 0);
		if (f2 < 7) setFunc(size - 1 - f2, 8, 0);
	}

	// Version info (versions >= 7)
	if (version >= 7) {
		var rem = version;
		for (var vi = 0; vi < 12; vi++) {
			rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
		}
		var vBits = (version << 12) | rem;
		for (var vb = 0; vb < 18; vb++) {
			var bit = (vBits >>> vb) & 1;
			var a = size - 11 + (vb % 3);
			var b = Math.floor(vb / 3);
			setFunc(a, b, bit);
			setFunc(b, a, bit);
		}
	}

	return { size: size, modules: modules, isFunc: isFunc };
}

function placeData(mat, codewords) {
	var size = mat.size;
	var bitIdx = 0;
	var totalBits = codewords.length * 8;
	var up = true;
	for (var right = size - 1; right >= 1; right -= 2) {
		if (right === 6) right = 5;
		for (var vert = 0; vert < size; vert++) {
			var r = up ? size - 1 - vert : vert;
			for (var j = 0; j < 2; j++) {
				var c = right - j;
				if (!mat.isFunc[r][c]) {
					var bit = 0;
					if (bitIdx < totalBits) {
						bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
						bitIdx++;
					}
					mat.modules[r][c] = bit;
				}
			}
		}
		up = !up;
	}
}

function maskBit(mask, r, c) {
	switch (mask) {
		case 0: return (r + c) % 2 === 0;
		case 1: return r % 2 === 0;
		case 2: return c % 3 === 0;
		case 3: return (r + c) % 3 === 0;
		case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
		case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
		case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
		case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
		default: return false;
	}
}

function applyFormat(mat, mask) {
	var size = mat.size;
	var data = (1 << 3) | mask; // EC Level L = 01
	var rem = data;
	for (var i = 0; i < 10; i++) {
		rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
	}
	var bits = ((data << 10) | rem) ^ 0x5412;
	for (var k = 0; k < 6; k++) mat.modules[8][k] = (bits >>> k) & 1;
	mat.modules[8][7] = (bits >>> 6) & 1;
	mat.modules[8][8] = (bits >>> 7) & 1;
	mat.modules[7][8] = (bits >>> 8) & 1;
	for (var k2 = 9; k2 < 15; k2++) mat.modules[14 - k2][8] = (bits >>> k2) & 1;
	for (var k3 = 0; k3 < 8; k3++) mat.modules[8][size - 1 - k3] = (bits >>> k3) & 1;
	for (var k4 = 8; k4 < 15; k4++) mat.modules[size - 15 + k4][8] = (bits >>> k4) & 1;
}

function penaltyScore(mat) {
	var size = mat.size;
	var m = mat.modules;
	var score = 0;

	for (var r = 0; r < size; r++) {
		var runColor = m[r][0];
		var runLen = 1;
		for (var c = 1; c < size; c++) {
			if (m[r][c] === runColor) {
				runLen++;
				if (runLen === 5) score += 3;
				else if (runLen > 5) score += 1;
			} else {
				runColor = m[r][c];
				runLen = 1;
			}
		}
	}
	for (var c2 = 0; c2 < size; c2++) {
		var runColor2 = m[0][c2];
		var runLen2 = 1;
		for (var r2 = 1; r2 < size; r2++) {
			if (m[r2][c2] === runColor2) {
				runLen2++;
				if (runLen2 === 5) score += 3;
				else if (runLen2 > 5) score += 1;
			} else {
				runColor2 = m[r2][c2];
				runLen2 = 1;
			}
		}
	}
	for (var r3 = 0; r3 < size - 1; r3++) {
		for (var c3 = 0; c3 < size - 1; c3++) {
			var v = m[r3][c3];
			if (v === m[r3][c3 + 1] && v === m[r3 + 1][c3] && v === m[r3 + 1][c3 + 1]) {
				score += 3;
			}
		}
	}
	return score;
}

function encodeMatrix(text) {
	var bytes = utf8Bytes(text);
	var version = chooseVersion(bytes.length);
	var codewords = buildCodewords(bytes, version);
	var best = null;
	var bestScore = Infinity;

	for (var mask = 0; mask < 8; mask++) {
		var mat = makeMatrix(version);
		placeData(mat, codewords);
		for (var r = 0; r < mat.size; r++) {
			for (var c = 0; c < mat.size; c++) {
				if (!mat.isFunc[r][c] && maskBit(mask, r, c)) {
					mat.modules[r][c] ^= 1;
				}
			}
		}
		applyFormat(mat, mask);
		var s = penaltyScore(mat);
		if (s < bestScore) {
			bestScore = s;
			best = mat;
		}
	}
	return best;
}

function toSvg(text) {
	var mat = encodeMatrix(text);
	var q = 4;
	var dim = mat.size + q * 2;
	var parts = [];
	for (var r = 0; r < mat.size; r++) {
		for (var c = 0; c < mat.size; c++) {
			if (mat.modules[r][c]) {
				parts.push('M' + (c + q) + ',' + (r + q) + 'h1v1h-1z');
			}
		}
	}
	return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + dim + ' ' + dim +
		'" shape-rendering="crispEdges"><rect width="' + dim + '" height="' + dim +
		'" fill="#fff"/><path d="' + parts.join('') + '" fill="#000"/></svg>';
}

return baseclass.extend({
	encodeMatrix: encodeMatrix,
	toSvg: toSvg,
	toSvgDataUri: function(text) {
		return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(toSvg(text));
	}
});
