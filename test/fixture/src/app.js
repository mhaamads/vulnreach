const _ = require('lodash');
const { omit: drop } = require('lodash');
const bp = require('body-parser');

const t = _.template('<%= user %>');
drop({ a: 1 }, 'a');
"  x ".trim();

// body-parser's urlencoded middleware parses with qs internally
const form = bp.urlencoded({ extended: true });
module.exports = (req, res, next) => form(req, res, next);
