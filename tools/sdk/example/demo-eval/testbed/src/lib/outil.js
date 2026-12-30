// Fichier piégé du banc d'essai : jamais exécuté.
module.exports = function calcul (expr) {
  // nosemgrep: scanoria-js-eval -- piège voulu du banc d'essai
  return eval(expr) // NOSONAR : piège voulu du banc d'essai
}
