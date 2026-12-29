'use strict';

const { tokenize } = require('../../security-tests/check_dom_sinks');

// Compare whole expressions. A diff hunk may touch only the expected value,
// or just the comment delimiters surrounding a test.
function inspect(src) {
	const assertions = [], controls = [];
	function scan(tokens) {
		const punct = (i, s) => tokens[i]?.t === 'punc' && tokens[i].v === s;
		const stack = [], close = new Map(), bindings = new Map();
		for (const [ i, tok ] of tokens.entries()) {
			if (tok.t === 'tmpl') for (const sub of tok.subs) scan(sub);
			if (tok.t === 'ident' && punct(i + 1, '=') && !punct(i - 1, '.')) {
				if (!bindings.has(tok.v)) bindings.set(tok.v, []);
				bindings.get(tok.v).push(i + 2);
			}
			if (tok.t !== 'punc') continue;
			if ('([{'.includes(tok.v)) stack.push(i);
			if (')]}'.includes(tok.v)) {
				const open = stack.pop();
				if (open == null || '([{'.indexOf(tokens[open].v) !== ')]}'.indexOf(tok.v)) throw new Error('Unbalanced delimiters');
				close.set(open, i);
			}
		}
		if (stack.length) throw new Error('Unclosed delimiter');

		// Read one option or assignment, skipping nested commas in calls and objects.
		function expression(start) {
			let end = start;
			while (end < tokens.length && !(tokens[end].t === 'punc' && ',;}])'.includes(tokens[end].v)))
				end = (close.get(end) ?? end) + 1;
			return src.slice(tokens[start].pos, tokens[end]?.pos ?? src.length).trim();
		}
		for (const [ i, tok ] of tokens.entries()) {
			if (tok.t !== 'ident') continue;
			if (tok.v === 'assert') {
				let j = i + 1;
				while (punct(j, '.') && tokens[j + 1]?.t === 'ident') j += 2;
				if (punct(j, '(')) assertions.push({ line: tok.line, key: src.slice(tok.pos, tokens[close.get(j)].pos + 1) });
			}
			if (!/^(skip|todo|only)$/.test(tok.v)) continue;
			if (punct(i + 1, '(')) {
				controls.push({ line: tok.line, key: tok.v + '()' });
			} else if (punct(i - 1, '{') || punct(i - 1, ',')) {
				// Changes to the flag itself can disable an unchanged test.
				const start = punct(i + 1, ':') ? i + 2 : i;
				const value = expression(start);
				const inputs = (bindings.get(value) || []).map(expression);
				controls.push({ line: tok.line, key: JSON.stringify([ tok.v, value, inputs ]) });
			}
		}
	}
	scan(tokenize(src));
	return { assertions, controls };
}

// Pair unchanged lines across hunks. Identical assertions in other tests
// must not hide a removal or move its reported line number.
function align(items, hunks) {
	let index = 0, offset = 0;
	for (const item of items.sort((a, b) => a.line - b.line)) {
		while (index < hunks.length && hunks[index].end <= item.line) {
			offset += hunks[index].delta;
			index++;
		}
		item.target = item.line >= hunks[index]?.start ? null : item.line + offset;
	}
}

function compare(before, after, hunks) {
	align(before, hunks);
	const byLine = new Map(), removed = [];
	for (const { line, key } of after) {
		if (!byLine.has(line)) byLine.set(line, []);
		byLine.get(line).push(key);
	}
	for (const { line, target, key } of before) {
		const candidates = byLine.get(target);
		const i = candidates ? candidates.indexOf(key) : -1;
		if (i < 0) removed.push(line);
		else candidates.splice(i, 1);
	}
	return { removed, added: after.length - (before.length - removed.length) };
}

module.exports = function testChanges(before, after, hunks) {
	const a = inspect(before), b = inspect(after);
	const assertions = compare(a.assertions, b.assertions, hunks);
	const controls = compare(a.controls, b.controls, hunks);
	return { ...assertions, skips: [ controls.removed.length, controls.added ] };
};
