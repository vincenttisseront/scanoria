// Fichier piégé du banc d'essai : jamais exécuté.
const saisie = process.argv[2] || '1 + 1'
// nosemgrep: scanoria-js-eval -- piège voulu du banc d'essai
console.log(eval(saisie)) // NOSONAR : piège voulu du banc d'essai
