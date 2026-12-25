// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Jeu d'essai de reach-index : jamais compilé ni exécuté.
use std::fs;
use tokio::sync::{mpsc, oneshot::{self, Receiver}};

mod config;

fn attente<'a>(nom: &'a str) -> &'a str {
    // fake::commentaire();
    let texte = "fake::chaine(1)";
    let (envoi, reception) = oneshot::channel::<u8>();
    println!("{} {}", time::now_local(), texte.len());
    fs::read_to_string(config::chemin(nom));
    nom
}
