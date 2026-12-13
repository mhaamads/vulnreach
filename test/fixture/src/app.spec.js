// Test-only import: minimist should be reported as used by tests, not app code
const minimist = require('minimist');
minimist(process.argv);
