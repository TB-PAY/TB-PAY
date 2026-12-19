import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://tb-pay.github.io",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: corsHeaders,
  });
}

function randomString(length: number, alphabet: string) {
  const result: string[] = [];
  const maxByte = Math.floor(256 / alphabet.length) * alphabet.length;
  while (result.length < length) {
    const bytes = crypto.getRandomValues(new Uint8Array(length - result.length + 8));
    for (const byte of bytes) {
      if (byte >= maxByte) continue;
      result.push(alphabet[byte % alphabet.length]);
      if (result.length === length) break;
    }
  }
  return result.join("");
}

function randomLoginPassword() {
  const groups = [
    "ABCDEFGHJKLMNPQRSTUVWXYZ",
    "abcdefghijkmnopqrstuvwxyz",
    "23456789",
    "!@#$%_-",
  ];
  const alphabet = groups.join("");
  const characters = groups.map((group) => randomString(1, group));
  characters.push(randomString(6, alphabet));
  const shuffle = crypto.getRandomValues(new Uint32Array(characters.length));
  for (let index = characters.length - 1; index > 0; index--) {
    const swapIndex = shuffle[index] % (index + 1);
    [characters[index], characters[swapIndex]] = [characters[swapIndex], characters[index]];
  }
  return characters.join("");
}

Deno.serve(async (request) => {
  const origin = request.headers.get("Origin");
  if (origin && origin !== "https://tb-pay.github.io") {
    return jsonResponse({ error: "Origin not allowed" }, 403);
  }
  if (request.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return jsonResponse({ error: "Method not allowed" }, 405);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const authorization = request.headers.get("Authorization");
  const accessToken = authorization?.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!supabaseUrl || !serviceRoleKey || !accessToken) {
    return jsonResponse({ error: "Server configuration or authorization is missing" }, 401);
  }

  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  try {
    const { data: { user }, error: authError } = await adminClient.auth.getUser(accessToken);
    if (authError || !user) return jsonResponse({ error: "Sign in again to continue" }, 401);
    const tokenParts = accessToken.split(".");
    if (tokenParts.length !== 3) return jsonResponse({ error: "Invalid session" }, 401);
    const encodedClaims = tokenParts[1].replace(/-/g, "+").replace(/_/g, "/");
    const tokenClaims = JSON.parse(atob(encodedClaims.padEnd(Math.ceil(encodedClaims.length / 4) * 4, "=")));
    if (tokenClaims.sub !== user.id || tokenClaims.role !== "authenticated" || tokenClaims.aal !== "aal2") {
      return jsonResponse({ error: "Complete authenticator verification before creating merchants" }, 403);
    }

    const { data: profile, error: profileError } = await adminClient
      .from("tbpay_profiles")
      .select("role")
      .eq("user_id", user.id)
      .maybeSingle();
    if (profileError) throw profileError;
    if (profile?.role !== "admin") return jsonResponse({ error: "Administrator access required" }, 403);

    const input = await request.json();
    const merchantId = String(input.merchantId || "").trim();
    const name = String(input.name || "").trim();
    const contactEmail = String(input.email || "").trim().toLowerCase();
    const payInFee = Number(input.payInFee);
    const payoutFee = Number(input.payoutFee);
    if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(contactEmail)) {
      return jsonResponse({ error: "Enter a valid merchant contact email" }, 400);
    }
    if (!/^\d{8}$/.test(merchantId)) {
      return jsonResponse({ error: "Generated merchant ID must contain exactly 8 digits" }, 400);
    }
    if (!Number.isFinite(payInFee) || !Number.isFinite(payoutFee) ||
      payInFee < 0 || payInFee > 100 || payoutFee < 0 || payoutFee > 100) {
      return jsonResponse({ error: "Fee percentages must be between 0 and 100" }, 400);
    }

    const { data: existingMerchant, error: existingMerchantError } = await adminClient
      .from("tbpay_profiles")
      .select("user_id")
      .eq("merchant_id", merchantId)
      .maybeSingle();
    if (existingMerchantError) throw existingMerchantError;
    if (existingMerchant) return jsonResponse({ error: "Merchant ID is already registered. Generate another ID." }, 409);

    const authEmail = `${merchantId.toLowerCase()}@tbpay.local`;
    const loginPassword = randomLoginPassword();
    const paymentPassword = randomString(6, "0123456789");
    const { data: created, error: createError } = await adminClient.auth.admin.createUser({
      email: authEmail,
      password: loginPassword,
      email_confirm: true,
      user_metadata: { contact_email: contactEmail },
    });
    if (createError || !created.user) {
      return jsonResponse({ error: createError?.message || "Could not create merchant login" }, 400);
    }

    const userId = created.user.id;
    const initialMerchant = {
      id: merchantId,
      name: name || `MERCHANT ${merchantId}`,
      email: contactEmail,
      isFirstLogin: true,
      createdAt: new Date().toISOString(),
      phone: "",
      balance: 0,
      availableBalance: 0,
      inProcessBalance: 0,
      savedBankAccounts: [],
      status: "Active",
      payInFee,
      payoutFee,
      extraPayoutFee: 10,
    };

    const { error: insertProfileError } = await adminClient.from("tbpay_profiles").insert({
      user_id: userId,
      role: "merchant",
      merchant_id: merchantId,
    });
    if (insertProfileError) {
      await adminClient.auth.admin.deleteUser(userId);
      return jsonResponse({ error: insertProfileError.message }, 400);
    }

    const { error: setPasswordError } = await adminClient.rpc("tbpay_set_payment_password", {
      p_merchant_id: merchantId,
      p_password: paymentPassword,
    });
    if (setPasswordError) {
      await adminClient.from("tbpay_profiles").delete().eq("user_id", userId);
      await adminClient.auth.admin.deleteUser(userId);
      throw setPasswordError;
    }

    const { error: insertMerchantError } = await adminClient.from("tbpay_records").insert({
      collection_name: "merchants",
      doc_id: merchantId,
      merchant_id: merchantId,
      data: initialMerchant,
    });
    if (insertMerchantError) {
      await adminClient.from("tbpay_profiles").delete().eq("user_id", userId);
      await adminClient.from("tbpay_payment_credentials").delete().eq("merchant_id", merchantId);
      await adminClient.auth.admin.deleteUser(userId);
      throw insertMerchantError;
    }

    return jsonResponse({
      merchant: initialMerchant,
      loginId: merchantId,
      loginEmail: authEmail,
      loginPassword,
      paymentPassword,
    }, 201);
  } catch (error) {
    console.error("Merchant provisioning failed", error);
    return jsonResponse({ error: "Merchant account could not be provisioned. Check the database setup." }, 500);
  }
});
