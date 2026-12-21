CreativeNest 2 — Gallery integration patch

IMPORTANT:
- The server.js code you supplied already includes the Cloudinary gallery API.
- Your package.json already includes cloudinary and multer.
- This ZIP is an integration patch, not a complete replacement website ZIP.
  It intentionally does not overwrite your existing LiveKit/auth/class code.

Files:
1. gallery.css — add inside your current <style>.
2. gallery-admin.html — add the Gallery tab button and admin panel.
3. gallery-student.html — add the student read-only gallery section.
4. gallery-functions.js — add its contents inside your existing main <script>,
   before the final boot(); call.

One small adjustment:
- In your existing showAdminTab(name, button) function, add:
    if(name === "gallery") loadGallery("adminGalleryList", true);
  You may omit this if using openAdminGallery(), which loads it already.

- In showApp(), after the existing loadAll() call, optionally add:
    if(me.role !== "admin") openStudentGallery();
  This automatically loads the student gallery after login.

Cloudinary Render environment variables required:
CLOUDINARY_CLOUD_NAME
CLOUDINARY_API_KEY
CLOUDINARY_API_SECRET

Do not replace or share your LiveKit API key/secret. They are separate.

File limits from your current server.js:
- Maximum upload size: 100 MB.
- Allowed images: JPG, PNG, GIF, WEBP.
- Allowed videos: MP4, WEBM, OGG, MOV.

Deployment note:
Your current server stores gallery metadata in SQLite. If DB_PATH points to
/tmp on Render, metadata may be lost when the instance restarts/redeploys.
Use a persistent Render disk path for DB_PATH if you want the gallery index
to persist. Cloudinary stores the actual media files.
