# Playback Security

Open **Playback Security** in the admin menu. Enter the websites hosting your browser player under
**Allowed domains**. Use names such as `player.example.org` or `localhost:3000`, one per line.
A domain entry covers that exact host and optional port. Add subdomains individually. Same-origin
playback on the streaming server is allowed.

Click **Generate new key**, then copy a source or adaptive `.m3u8` URL from the stream list on
that page. Source links require HLS to be enabled in MediaMTX. Adaptive links require ABR to be active
on the stream. Use the URL in your browser player. With hls.js, the player fetches the playlist and
segments using CORS. When embedding native HLS in a video element, set `crossorigin="anonymous"`
before setting the source.

The server signs links per stream using a 256-bit random key. A second click rotates the signing key
and revokes old links on their next playlist or segment request. Already buffered video can play
until its buffer runs out. Signed-in viewers with access can still use the dashboard. Private
streams also require an authorized session or an existing read credential sent in the Authorization header.
Publishing and direct RTSP, RTMP, and SRT stay
under their existing credentials. Public watch pages direct viewers to obtain a protected playlist
after the key is enabled.

A signed link is a bearer credential. Share it with the intended player and use HTTPS. A browser
checks CORS against the allowed domains. Standalone clients can still use a valid signed link.
The standalone installer keeps HLS URL query strings out of Nginx access logs. If you run your own
proxy or CDN, keep those query strings out of access and diagnostic logs and respect `Cache-Control: no-store`.
