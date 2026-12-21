/* CREATIVE NEST 2 — GALLERY INTEGRATION PATCH
   Your supplied server.js already has:
   GET /api/media
   POST /api/admin/media (admin only; multipart field name: media)
   DELETE /api/admin/media/:id (admin only)

   1) Add the CSS from gallery.css inside your existing <style>.
   2) Add the HTML snippets from gallery-admin.html and gallery-student.html.
   3) Add gallery-functions.js contents INSIDE your existing main <script>,
      before the final boot(); line.
*/

async function galleryRequest(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      ...(token ? { Authorization: "Bearer " + token } : {}),
      ...(options.headers || {})
    }
  });
  let data;
  try { data = await response.json(); }
  catch { throw new Error("Server returned an invalid response."); }
  if (!response.ok) throw new Error(data.error || "Gallery request failed.");
  return data;
}

function galleryElement(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

async function loadGallery(targetId, adminMode = false) {
  const root = document.getElementById(targetId);
  if (!root) return;
  root.innerHTML = '<div class="muted">Loading gallery…</div>';
  try {
    const data = await galleryRequest("/api/media");
    root.innerHTML = "";
    if (!Array.isArray(data.media) || !data.media.length) {
      root.append(galleryElement("div", "muted", "No photos or videos have been added yet."));
      return;
    }
    const grid = galleryElement("div", "gallery-grid");
    data.media.forEach(item => {
      const card = galleryElement("article", "gallery-card");
      const media = item.type === "video"
        ? galleryElement("video", "gallery-media")
        : galleryElement("img", "gallery-media");
      media.src = item.url;
      if (item.type === "video") {
        media.controls = true;
        media.playsInline = true;
        media.preload = "metadata";
      } else {
        media.alt = item.name || "CreativeNest gallery image";
        media.loading = "lazy";
      }
      const name = galleryElement("div", "gallery-name", item.name || "Untitled media");
      card.append(media, name);
      if (adminMode) {
        const del = galleryElement("button", "danger gallery-delete", "Delete");
        del.type = "button";
        del.addEventListener("click", async () => {
          if (!confirm("Delete this gallery item?")) return;
          del.disabled = true;
          try {
            await galleryRequest("/api/admin/media/" + encodeURIComponent(item.id), { method: "DELETE" });
            notify("Gallery item deleted.");
            await loadGallery(targetId, true);
          } catch (err) {
            notify(err.message);
            del.disabled = false;
          }
        });
        card.append(del);
      }
      grid.append(card);
    });
    root.append(grid);
  } catch (err) {
    root.textContent = err.message;
  }
}

async function uploadGalleryMedia() {
  const input = document.getElementById("galleryFile");
  const status = document.getElementById("galleryUploadStatus");
  const button = document.getElementById("galleryUploadBtn");
  if (!input || !input.files || !input.files[0]) {
    if (status) status.textContent = "Choose an image or video first.";
    return;
  }
  const file = input.files[0];
  if (!file.type.startsWith("image/") && !file.type.startsWith("video/")) {
    status.textContent = "Choose an image or video file.";
    return;
  }
  const form = new FormData();
  form.append("media", file);
  button.disabled = true;
  status.textContent = "Uploading… please wait.";
  try {
    await galleryRequest("/api/admin/media", { method: "POST", body: form });
    input.value = "";
    status.textContent = "Upload complete.";
    notify("Gallery upload successful.");
    await loadGallery("adminGalleryList", true);
  } catch (err) {
    status.textContent = err.message;
  } finally {
    button.disabled = false;
  }
}

/* Call this when opening the admin Gallery tab. */
function openAdminGallery(button) {
  showAdminTab("gallery", button);
  loadGallery("adminGalleryList", true);
}

/* Call this when the student opens the Gallery section. */
function openStudentGallery() {
  const section = document.getElementById("studentGallerySection");
  if (section) section.classList.remove("hidden");
  loadGallery("studentGalleryList", false);
}
