// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Cas annotés des règles de teinte étendues (1.6.1, Q1) : jamais exécuté.
import java.io.*;
import java.net.URL;
import java.nio.file.Paths;
import java.sql.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

class Flow extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {
    String host = req.getParameter("host");
    // ruleid: scanoria-java-taint-command
    Runtime.getRuntime().exec("ping " + host);
    // ok: scanoria-java-taint-command
    Runtime.getRuntime().exec("ping localhost");
    // ruleid: scanoria-java-taint-path
    File f = new File("/srv", host);
    // ruleid: scanoria-java-taint-ssrf
    URL u = new URL(req.getParameter("u"));
    // ruleid: scanoria-java-taint-redirect
    res.sendRedirect(req.getParameter("next"));
    // ok: scanoria-java-taint-redirect
    res.sendRedirect("/home");
    // ruleid: scanoria-java-taint-deserialization
    ObjectInputStream in = new ObjectInputStream(req.getInputStream());
  }

  void sql(HttpServletRequest req, Connection c) throws Exception {
    Statement s = c.createStatement();
    String q = "SELECT * FROM t WHERE n = '" + req.getParameter("n") + "'";
    // ruleid: scanoria-java-taint-sql
    s.executeQuery(q);
    int id = Integer.parseInt(req.getParameter("id"));
    // ok: scanoria-java-taint-sql
    s.executeQuery("SELECT * FROM t WHERE id = " + id);
    // ok: scanoria-java-taint-sql
    c.prepareStatement("SELECT * FROM t WHERE n = ?");
  }

  @GetMapping("/f/{name}")
  public Object file(@PathVariable String name) {
    // ruleid: scanoria-java-taint-path
    return Paths.get("/srv", name);
  }
}
