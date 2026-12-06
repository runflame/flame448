// Check the same public corpus as tests/conformance_model.rs with an independent library.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { DecafPoint } = require('@noble/curves/ed448');

const decode = (hex) => DecafPoint.fromHex(hex);

function multiply(point, scalarHex) {
  const k = BigInt('0x' + Buffer.from(scalarHex, 'hex').reverse().toString('hex'));
  // Public test data. This Noble entry point also accepts zero.
  return point.multiplyUnsafe(k);
}

function check(fields, line) {
  const [tag, a, b, c] = fields;
  const context = `line ${line} (${tag})`;
  let result;
  let expected = fields[fields.length - 1];
  switch (tag) {
    case 'invalid':
      assert.throws(() => decode(a), /not valid encoding of DecafPoint/, context);
      return;
    case 'valid': result = decode(a); break;
    case 'add': result = decode(a).add(decode(b)); break;
    case 'sub': result = decode(a).subtract(decode(b)); break;
    case 'double': result = decode(a).add(decode(a)); break;
    case 'neg': result = DecafPoint.ZERO.subtract(decode(a)); break;
    case 'mul': result = multiply(decode(b), a); break;
    case 'basemul': result = multiply(DecafPoint.BASE, a); break;
    case 'uniform': result = DecafPoint.hashToCurve(a); break;
    case 'double_base': result = multiply(decode(b), a).add(multiply(DecafPoint.BASE, c)); break;
    case 'sum':
      expected = a;
      result = DecafPoint.ZERO;
      for (let i = 2; i < fields.length; i += 2) {
        result = result.add(multiply(decode(fields[i + 1]), fields[i]));
      }
      break;
    default: assert.fail(`unknown operation on ${context}`);
  }
  assert.equal(result.toHex(), expected, context);
}

const corpus = join(__dirname, '../../tests/vectors/conformance_rfc9496_model.txt');
let count = 0;
for (const [index, line] of readFileSync(corpus, 'utf8').split(/\r?\n/).entries()) {
  const row = line.trim();
  if (!row || row.startsWith('#')) continue;
  check(row.split(/\s+/), index + 1);
  count++;
}
assert.equal(count, 1000);
console.log(`@noble/curves matched all ${count} Decaf448 conformance cases`);
