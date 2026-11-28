const DEFAULT_PUBLIC_KEY =
  "d205f8f4abae6fb56fb076b9f48005f253f1e5715f903deb7a85585544405d3e";

function hexToBytes(hex) {
  const clean = (hex || "").trim();
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return bytes;
}

async function verifyDiscordRequest(request, rawBody, publicKeyHex) {
  const signature = request.headers.get("x-signature-ed25519");
  const timestamp = request.headers.get("x-signature-timestamp");
  const keyHex = (publicKeyHex || DEFAULT_PUBLIC_KEY).trim();
  if (!signature || !timestamp || !keyHex) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      hexToBytes(keyHex),
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    const message = new TextEncoder().encode(timestamp + rawBody);
    return await crypto.subtle.verify(
      "Ed25519",
      key,
      hexToBytes(signature),
      message
    );
  } catch {
    return false;
  }
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return new Response("Bot is alive!", { status: 200 });
    }

    const rawBody = await request.text();
    const isValid = await verifyDiscordRequest(
      request,
      rawBody,
      env.DISCORD_PUBLIC_KEY
    );

    if (!isValid) {
      return new Response("Invalid request signature", { status: 401 });
    }

    try {
      const interaction = JSON.parse(rawBody);

      if (interaction.type === 1) {
        return Response.json({ type: 1 });
      }

      if (interaction.type === 2 && interaction.data?.name === "ping") {
        const hasToken = Boolean(
          env.DISCORD_BOT_TOKEN && env.DISCORD_BOT_TOKEN.trim().length > 0
        );
        return Response.json({
          type: 4,
          data: {
            content: `Pong! Worker is online. Token configured: ${hasToken ? "Yes" : "No"}`,
          },
        });
      }

      return Response.json({
        type: 4,
        data: { content: "Interaction received.", flags: 64 },
      });
    } catch (err) {
      return Response.json({
        type: 4,
        data: { content: `Error: ${err.message}`, flags: 64 },
      });
    }
  },
};
