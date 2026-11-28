const DISCORD_API = "https://discord.com/api/v10";
const ADMIN_PERMISSION = 1n << 3n; // Administrator (0x8)

// Optional: put your Discord user IDs here to strictly allowlist specific admins
const ALLOWED_ADMIN_IDS = new Set([
  // "123456789012345678",
]);

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

async function verifyDiscordRequest(request, rawBody, publicKeyHex) {
  const signature = request.headers.get("x-signature-ed25519");
  const timestamp = request.headers.get("x-signature-timestamp");
  if (!signature || !timestamp || !publicKeyHex) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      hexToBytes(publicKeyHex),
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

function isAuthorizedAdmin(interaction) {
  const userId = interaction.member?.user?.id || interaction.user?.id;
  if (ALLOWED_ADMIN_IDS.size > 0) {
    return Boolean(userId && ALLOWED_ADMIN_IDS.has(userId));
  }
  const perms = BigInt(interaction.member?.permissions || "0");
  return (perms & ADMIN_PERMISSION) === ADMIN_PERMISSION;
}

function ephemeralMessage(content) {
  return Response.json({
    type: 4, // CHANNEL_MESSAGE_WITH_SOURCE
    data: {
      content,
      flags: 64, // EPHEMERAL
    },
  });
}

function buildAdminPanel(statusText = "Choose a target member and a moderation action below.") {
  return {
    embeds: [
      {
        title: "Server Moderation Panel",
        description: statusText,
        color: 0xed4245,
        fields: [
          { name: "Actions", value: "Kick • Ban • Unban • Mute • Unmute", inline: false },
          { name: "Note", value: "Select a user first for Kick/Ban/Mute/Unmute. Use Unban to enter a banned user ID.", inline: false },
        ],
      },
    ],
    components: [
      {
        type: 1, // ACTION_ROW
        components: [
          {
            type: 5, // USER_SELECT
            custom_id: "mod_target_user",
            placeholder: "Select a target member...",
            min_values: 1,
            max_values: 1,
          },
        ],
      },
      {
        type: 1, // ACTION_ROW
        components: [
          { type: 2, style: 4, custom_id: "mod_btn_kick", label: "Kick" },
          { type: 2, style: 4, custom_id: "mod_btn_ban", label: "Ban" },
          { type: 2, style: 2, custom_id: "mod_btn_unban", label: "Unban" },
          { type: 2, style: 3, custom_id: "mod_btn_mute", label: "Mute" },
          { type: 2, style: 1, custom_id: "mod_btn_unmute", label: "Unmute" },
        ],
      },
    ],
  };
}

function buildActionModal(action, defaultUserId = "") {
  const isMute = action === "mute";
  const isUnban = action === "unban";

  const components = [];

  if (isUnban) {
    components.push({
      type: 1,
      components: [
        {
          type: 4, // TEXT_INPUT
          custom_id: "target_user_id",
          label: "Target User ID",
          style: 1, // SHORT
          placeholder: "e.g. 123456789012345678",
          value: defaultUserId,
          required: true,
        },
      ],
    });
  }

  if (isMute) {
    components.push({
      type: 1,
      components: [
        {
          type: 4,
          custom_id: "mute_minutes",
          label: "Mute Duration (minutes, max 40320)",
          style: 1,
          placeholder: "10",
          value: "10",
          required: true,
        },
      ],
    });
  }

  components.push({
    type: 1,
    components: [
      {
        type: 4,
        custom_id: "mod_reason",
        label: "Reason (optional)",
        style: 2, // PARAGRAPH
        placeholder: "Enter moderation reason...",
        required: false,
      },
    ],
  });

  const titles = {
    kick: "Kick Member",
    ban: "Ban Member",
    unban: "Unban User",
    mute: "Mute Member (Timeout)",
    unmute: "Unmute Member",
  };

  return {
    type: 9, // MODAL
    data: {
      custom_id: `mod_modal_${action}`,
      title: titles[action] || "Moderation Action",
      components,
    },
  };
}

function getSelectedUserIdFromMessage(interaction) {
  const rows = interaction.message?.components || [];
  for (const row of rows) {
    for (const comp of row.components || []) {
      if (comp.custom_id === "mod_target_user" && comp.default_values?.length) {
        return comp.default_values[0].id;
      }
    }
  }
  return interaction.data?.values?.[0] || null;
}

async function discordModRequest(method, path, token, reason, body = null) {
  const headers = {
    Authorization: `Bot ${token}`,
  };
  if (reason) {
    headers["X-Audit-Log-Reason"] = encodeURIComponent(reason.slice(0, 512));
  }
  if (body !== null) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(`${DISCORD_API}${path}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Discord API ${res.status}: ${errText}`);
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

    const interaction = JSON.parse(rawBody);

    // Type 1 = PING
    if (interaction.type === 1) {
      return Response.json({ type: 1 });
    }

    if (!isAuthorizedAdmin(interaction)) {
      return ephemeralMessage("You do not have permission to use this admin panel.");
    }

    // Type 2 = Slash Command (/ping)
    if (interaction.type === 2 && interaction.data?.name === "ping") {
      return Response.json({
        type: 4,
        data: buildAdminPanel(),
      });
    }

    // Type 3 = Message Component (Select menu or Button)
    if (interaction.type === 3) {
      const customId = interaction.data?.custom_id;

      if (customId === "mod_target_user") {
        const selectedId = interaction.data?.values?.[0];
        const panel = buildAdminPanel(`Selected target user: <@${selectedId}>`);
        // Persist selected user ID on the select menu so buttons can read it
        panel.components[0].components[0].default_values = [
          { id: selectedId, type: "user" },
        ];
        return Response.json({
          type: 7, // UPDATE_MESSAGE
          data: panel,
        });
      }

      if (customId?.startsWith("mod_btn_")) {
        const action = customId.replace("mod_btn_", "");
        const selectedId = getSelectedUserIdFromMessage(interaction);

        if (action !== "unban" && !selectedId) {
          return ephemeralMessage("Please select a target member from the dropdown first.");
        }

        // Unmute doesn't require extra inputs—run immediately
        if (action === "unmute") {
          try {
            await discordModRequest(
              "PATCH",
              `/guilds/${interaction.guild_id}/members/${selectedId}`,
              env.DISCORD_BOT_TOKEN,
              "Unmuted via Admin Panel",
              { communication_disabled_until: null }
            );
            return ephemeralMessage(`Unmuted <@${selectedId}>.`);
          } catch (err) {
            return ephemeralMessage(`Failed to unmute <@${selectedId}>: ${err.message}`);
          }
        }

        return Response.json(buildActionModal(action, selectedId || ""));
      }
    }

    // Type 5 = Modal Submit
    if (interaction.type === 5) {
      const customId = interaction.data?.custom_id || "";
      const action = customId.replace("mod_modal_", "");

      const fields = {};
      for (const row of interaction.data?.components || []) {
        for (const input of row.components || []) {
          fields[input.custom_id] = input.value?.trim() || "";
        }
      }

      const targetId =
        action === "unban"
          ? fields.target_user_id
          : getSelectedUserIdFromMessage(interaction);
      const reason = fields.mod_reason || "No reason provided";

      if (!targetId || !/^\d{17,20}$/.test(targetId)) {
        return ephemeralMessage("Invalid or missing Discord User ID.");
      }

      try {
        if (action === "kick") {
          await discordModRequest(
            "DELETE",
            `/guilds/${interaction.guild_id}/members/${targetId}`,
            env.DISCORD_BOT_TOKEN,
            reason
          );
          return ephemeralMessage(`Kicked <@${targetId}>. Reason: ${reason}`);
        }

        if (action === "ban") {
          await discordModRequest(
            "PUT",
            `/guilds/${interaction.guild_id}/bans/${targetId}`,
            env.DISCORD_BOT_TOKEN,
            reason,
            { delete_message_seconds: 0 }
          );
          return ephemeralMessage(`Banned <@${targetId}>. Reason: ${reason}`);
        }

        if (action === "unban") {
          await discordModRequest(
            "DELETE",
            `/guilds/${interaction.guild_id}/bans/${targetId}`,
            env.DISCORD_BOT_TOKEN,
            reason
          );
          return ephemeralMessage(`Unbanned user \`${targetId}\`. Reason: ${reason}`);
        }

        if (action === "mute") {
          const minutes = Number(fields.mute_minutes);
          if (!Number.isFinite(minutes) || minutes <= 0 || minutes > 40320) {
            return ephemeralMessage("Mute duration must be a number between 1 and 40320 minutes (28 days).");
          }
          const untilIso = new Date(Date.now() + minutes * 60 * 1000).toISOString();
          await discordModRequest(
            "PATCH",
            `/guilds/${interaction.guild_id}/members/${targetId}`,
            env.DISCORD_BOT_TOKEN,
            reason,
            { communication_disabled_until: untilIso }
          );
          return ephemeralMessage(
            `Muted <@${targetId}> for **${minutes} minute(s)**. Reason: ${reason}`
          );
        }
      } catch (err) {
        return ephemeralMessage(`Action failed: ${err.message}`);
      }
    }

    return ephemeralMessage("Unhandled interaction.");
  },
};
