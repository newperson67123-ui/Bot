export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return new Response("Bot is alive!", { status: 200 });
    }

    const rawBody = await request.text();
    const interaction = JSON.parse(rawBody);

    if (interaction.type === 1) {
      return Response.json({ type: 1 });
    }

    if (interaction.type === 2 && interaction.data?.name === "ping") {
      const hasSig = Boolean(request.headers.get("x-signature-ed25519"));
      const hasTs = Boolean(request.headers.get("x-signature-timestamp"));
      const hasToken = Boolean(
        env.DISCORD_BOT_TOKEN && env.DISCORD_BOT_TOKEN.trim().length > 0
      );

      return Response.json({
        type: 4,
        data: {
          content: `Pong! sig=${hasSig} ts=${hasTs} token=${hasToken}`,
        },
      });
    }

    return Response.json({
      type: 4,
      data: { content: "OK", flags: 64 },
    });
  },
};
