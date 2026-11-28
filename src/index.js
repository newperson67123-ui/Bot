export default {
  async fetch(request, env, ctx) {
    return new Response("Bot is alive!", {
      headers: { "content-type": "text/plain" },
    });
  },
};
