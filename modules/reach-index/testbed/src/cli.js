// Banc d'essai reach-index : minimist est importé ET appelé.
const parseArgs = require('minimist')

function main () {
  const argv = parseArgs(process.argv.slice(2))
  return argv
}

module.exports = { main }

// 1.1.0 : import interne au dépôt, relevé comme arête reach-index/local.
module.exports.title = require('./report').title
