// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Entrée dans un fichier, puits dans un autre (1.5.1, Q1) : jamais exécuté.
import java.io.*;

class Store {
  static File readDoc(String name) {
    String path = "/srv/" + name;
    // flow: interfile/java/Api.java:8
    // ruleid: scanoria-java-taint-path
    return new File(path);
  }
}
