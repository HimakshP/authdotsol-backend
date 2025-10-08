require("dotenv").config();

const express = require("express");
const cors = require("cors");
const { PublicKey } = require("@solana/web3.js");
const bs58 = require("bs58");
const nacl = require("tweetnacl");
const { createClient } = require("@supabase/supabase-js");

const app = express();
app.use(cors());
app.use(express.json());

const TextEncodingPolyfill = require("text-encoding");
Object.assign(global, {
  TextEncoder: TextEncodingPolyfill.TextEncoder,
  TextDecoder: TextEncodingPolyfill.TextDecoder,
});

const encoder = new TextEncoder();

// Initialize Supabase client
const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_SERVICE_ROLE;

if (!supabaseUrl || !supabaseKey) {
  console.error("❌ Missing Supabase environment variables!");
  console.error(
    "Make sure SUPABASE_URL and SUPABASE_ANON_KEY are set in your .env file"
  );
  process.exit(1);
}

const supabase = createClient(supabaseUrl, supabaseKey);

// Updated route to match your frontend call
app.post("/api/logins", async (req, res) => {
  const { domain, pubkey, site, timestamp, login_message, signature } =
    req.body;

  if (!domain || !pubkey || !login_message || !signature || !site) {
    return res.status(400).json({
      error: "Missing required fields",
      received: { domain, pubkey, site, timestamp, login_message, signature },
    });
  }

  try {
    const pubkeyString =
      typeof pubkey === "string" ? pubkey : pubkey.toBase58();

    console.log("🔍 Verifying signature...");
    console.log("📝 Message:", login_message);
    console.log("🔑 Public Key:", pubkeyString);
    console.log("✍️ Signature:", signature);

    // Verify the signature
    const isVerified = nacl.sign.detached.verify(
      encoder.encode(login_message),
      bs58.decode(signature),
      new PublicKey(pubkeyString).toBytes()
    );

    if (!isVerified) {
      return res.status(401).json({ error: "Signature verification failed!" });
    }

    // Store in Supabase instead of JSON file
    const { data, error } = await supabase.from("sol_logins").insert([
      {
        domain: domain,
        pubkey: pubkeyString,
        site: site,
        timestamp: timestamp || new Date().toISOString(),
        login_message: login_message,
        signature: signature,
      },
    ]);

    if (error) {
      console.error("❌ Supabase error:", error);
      return res.status(500).json({ error: "Database error" });
    }

    console.log("✅ Login stored successfully for domain:", domain);
    return res.status(200).json({
      success: true,
      domain,
      message: "Login verified and stored successfully",
    });
  } catch (err) {
    console.error("❌ Verification error:", err.message);
    return res
      .status(500)
      .json({ error: "Server error", details: err.message });
  }
});

// Keep the original auth route for backward compatibility
app.post("/api/auth", async (req, res) => {
  const { domain, pubkey, message, signature, site } = req.body;

  if (!domain || !pubkey || !message || !signature || !site) {
    return res.status(400).json({ error: "Missing required fields" });
  }

  try {
    const pubkeyString =
      typeof pubkey === "string" ? pubkey : pubkey.toBase58();

    const isVerified = nacl.sign.detached.verify(
      encoder.encode(message),
      bs58.decode(signature),
      new PublicKey(pubkeyString).toBytes()
    );

    if (!isVerified) {
      return res.status(401).json({ error: "Signature verification failed!" });
    }

    // Store in Supabase
    const { data, error } = await supabase.from("sol_logins").insert([
      {
        domain: domain,
        pubkey: pubkeyString,
        site: site,
        timestamp: new Date().toISOString(),
        login_message: message,
        signature: signature,
      },
    ]);

    if (error) {
      console.error("❌ Supabase error:", error);
      return res.status(500).json({ error: "Database error" });
    }

    return res.status(200).json({ success: true, domain });
  } catch (err) {
    console.error("❌ Verification error:", err.message);
    return res.status(500).json({ error: "Server error" });
  }
});

// Get logins by site (now from Supabase)
app.get("/api/logins/:site", async (req, res) => {
  const site = req.params.site;

  if (!site) return res.status(400).json({ error: "Missing site name" });

  try {
    const { data, error } = await supabase
      .from("sol_logins")
      .select("*")
      .eq("site", site)
      .order("timestamp", { ascending: false });

    if (error) {
      console.error("❌ Supabase error:", error);
      return res.status(500).json({ error: "Database error" });
    }

    return res.json({
      site,
      count: data.length,
      entries: data,
    });
  } catch (err) {
    console.error("❌ Error fetching logins:", err);
    return res.status(500).json({ error: "Server error" });
  }
});

// Get logins by domain (now from Supabase)
app.get("/api/user/:domain", async (req, res) => {
  const domain = req.params.domain;

  if (!domain) return res.status(400).json({ error: "Missing domain" });

  try {
    const { data, error } = await supabase
      .from("sol_logins")
      .select("*")
      .eq("domain", domain)
      .order("timestamp", { ascending: false });

    if (error) {
      console.error("❌ Supabase error:", error);
      return res.status(500).json({ error: "Database error" });
    }

    return res.json({
      domain,
      count: data.length,
      entries: data,
    });
  } catch (err) {
    console.error("❌ Error fetching user logins:", err);
    return res.status(500).json({ error: "Server error" });
  }
});

// Get all unique sites
app.get("/api/sites", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("sol_logins")
      .select("site")
      .order("site");

    if (error) {
      console.error("❌ Supabase error:", error);
      return res.status(500).json({ error: "Database error" });
    }

    // Get unique sites
    const uniqueSites = [...new Set(data.map((entry) => entry.site))];

    return res.json({
      sites: uniqueSites,
      count: uniqueSites.length,
    });
  } catch (err) {
    console.error("❌ Error fetching sites:", err);
    return res.status(500).json({ error: "Server error" });
  }
});

app.listen(3001, () => {
  console.log("✅ Authdotsol backend running at http://localhost:3001");
  console.log(
    "🔗 Make sure to set SUPABASE_URL and SUPABASE_ANON_KEY environment variables"
  );
});
