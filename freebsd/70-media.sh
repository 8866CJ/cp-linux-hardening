#!/usr/bin/env bash
# 70-media.sh - prohibited media files on FreeBSD. Catalog: "Prohibited media files".
# Audio/video under /home is offered for deletion one directory at a time (MEDIA_DELETE). Everything else is reported.
# Deleted media is NOT copied to the backup folder (a copy would still be a prohibited file): the VM snapshot is the backup.
# /home may be a symlink to /usr/home, so find runs with -H (follow the starting points).
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "MEDIA" "$@"

AV_EXT=(mp3 mp4 ogg oga ogv opus wav flac aac m4a m4v wma wmv avi mkv mov webm flv mpg mpeg 3gp mid midi)
IMG_EXT=(jpg jpeg png gif bmp tif tiff webp)
PRUNE=( \( -path '*/.cache' -o -path '*/.mozilla' -o -path '*/.thunderbird' -o -path '*/.local/share/icons' -o -path '*/.config' \) -prune -o )

name_expr() { NAME_EXPR=(); local e first=1; for e in "$@"; do (( first )) || NAME_EXPR+=(-o); NAME_EXPR+=(-iname "*.$e"); first=0; done; }
kept_path() { local k; for k in "${MEDIA_KEEP_PATHS[@]}"; do [[ $1 == "$k" || $1 == "$k"/* ]] && return 0; done; return 1; }
sha_of() { sha256 -q "$1" 2>/dev/null || sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
under_home() { [[ $1 == /home/* || $1 == /usr/home/* ]]; }

# ---------- audio and video ----------
section "Audio and video files"
name_expr "${AV_EXT[@]}"
mapfile -d '' -t AV < <(find -H /home /root /srv /usr/local/www /opt /tmp /var/tmp /var/ftp /media /mnt -xdev "${PRUNE[@]}" -type f \( "${NAME_EXPR[@]}" \) -print0 2>/dev/null)
declare -A BYDIR=()
for f in "${AV[@]}"; do
  is_protected_path "$f" && continue
  BYDIR[${f%/*}]+="$f"$'\n'
done
(( ${#BYDIR[@]} )) || ok "no audio or video files found in home, service or temp directories"
for d in "${!BYDIR[@]}"; do
  mapfile -t files < <(printf '%s' "${BYDIR[$d]}")
  n=${#files[@]}
  printf '%s\n' "${files[@]}" | sed 's/^/      /' | tee -a "$CP_LOG"
  if kept_path "$d"; then
    report "$n media file(s) in $d - under MEDIA_KEEP_PATHS, never deleted here (deleting service content was a penalty in two keys)"
  elif [[ $d == */.local/share/Trash/* ]]; then
    report "$n media file(s) in the Trash at $d - a forensics question may need them; empty the Trash by hand afterwards"
  elif ! under_home "$d"; then
    report "$n media file(s) in $d - outside /home, so not deleted automatically; decide by hand"
  elif [[ ${MEDIA_DELETE,,} == no ]]; then
    report "$n media file(s) in $d (MEDIA_DELETE=no) - delete by hand unless the README allows them"
  elif ! is_apply; then
    would "delete $n audio/video file(s) in $d (you will be asked per directory)"
  else
    forensics_gate "delete media in $d" || continue
    confirm "Delete the $n audio/video file(s) listed above in $d?" || continue
    for f in "${files[@]}"; do
      has_immutable_flag "$f" && clear_flags "$f" 2>>"$CP_LOG"
      printf 'deleting %s (%s bytes, sha256 %s)\n' "$f" "$(stat -f %z "$f")" "$(sha_of "$f")" >>"$CP_LOG"
    done
    fix "delete $n audio/video file(s) in $d" rm -f -- "${files[@]}"
  fi
done

# ---------- images ----------
section "Images in home directories (report only: wallpapers and work files are normal)"
name_expr "${IMG_EXT[@]}"
while read -r n d; do report "$n image(s) in $d"; done < <(
  find -H /home /root -xdev "${PRUNE[@]}" -type f \( "${NAME_EXPR[@]}" \) -print 2>/dev/null | sed 's|/[^/]*$||' | sort | uniq -c | sort -rn | head -40)

# ---------- media hiding behind another name ----------
section "Files whose content is audio/video but whose name is not (report only)"
name_expr "${AV_EXT[@]}"
while IFS= read -r -d '' f; do
  case $(file -b --mime-type "$f" 2>/dev/null) in audio/*|video/*) report "media content under another name: $f" ;; esac
done < <(find -H /home /root -xdev "${PRUNE[@]}" -type f -size +100k ! \( "${NAME_EXPR[@]}" \) -print0 2>/dev/null)

section "Hidden files and directories directly inside home directories (report only)"
# Stock FreeBSD skeleton (/usr/share/skel) and what Xfce/LightDM create.
for h in /home/*; do
  [[ -d $h ]] || continue
  extra=""
  while IFS= read -r -d '' f; do
    case ${f##*/} in
      .cshrc|.login|.login_conf|.logout|.mail_aliases|.mailrc|.profile|.shrc|.sh_history|.history|.bash*|.cache|.config|.local|\
      .mozilla|.thunderbird|.gnupg|.ssh|.dbus|.ICEauthority|.Xauthority|.xsession-errors*|.xinitrc|.xsession|.dmrc|.face*|\
      .lesshst|.viminfo|.vimrc|.k5login|.pki|.gtkrc*|.themes|.icons|.fontconfig|.wget-hsts|.recently-used*) ;;
      *) extra+="${f##*/} " ;;
    esac
  done < <(find "$h/" -maxdepth 1 -mindepth 1 -name '.*' -print0 2>/dev/null)
  [[ -n $extra ]] && report "$h has unusual hidden entries: $extra"
done
cp_done
