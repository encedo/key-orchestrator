#!/bin/sh
# Deploy orchestrator.encedo.com on the attest host from this checkout.
#
#   cd /opt/hem-keys-orchestrator && git pull && deploy/deploy.sh [all|nginx|app]
#
#   nginx  install deploy/nginx/*, test, reload (rolls back on a failed test)
#   app    build the image, replace the container (the previous one is started again if the new one does not answer)
#   all    nginx + app (default)
#
# Before the first run: DNS for orchestrator.encedo.com, and a certificate, e.g.
#   certbot certonly --webroot -w /var/www/acme -d orchestrator.encedo.com
# Runs as root.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=hem-keys-orchestrator
NAME=orchestrator
PORT=127.0.0.1:${KO_PUBLISH_PORT:-8091}
ORIGIN=${KO_ORIGIN:-https://orchestrator.encedo.com}
TRIAL=${KO_TRIAL:-on}

log() { echo "[deploy] $*"; }

deploy_nginx() {
    N=/etc/nginx
    BK=/root/nginx-backup-$(date +%Y%m%d-%H%M%S)
    mkdir -p "$BK"
    NEW=""    # files that did not exist before: removed again if the test fails
    for f in sites-available/orchestrator.encedo.com conf.d/orchestrator-limits.conf snippets/orchestrator-proxy.conf sites-enabled/orchestrator.encedo.com; do
        if [ -e "$N/$f" ]; then
            [ -L "$N/$f" ] || cp -p "$N/$f" "$BK/$(echo "$f" | tr / _)"
        else
            NEW="$NEW $N/$f"
        fi
    done
    install -m 644 "$REPO/deploy/nginx/orchestrator.encedo.com.conf" "$N/sites-available/orchestrator.encedo.com"
    install -m 644 "$REPO/deploy/nginx/orchestrator-limits.conf"     "$N/conf.d/orchestrator-limits.conf"
    install -m 644 "$REPO/deploy/nginx/orchestrator-proxy.conf"      "$N/snippets/orchestrator-proxy.conf"
    ln -sf ../sites-available/orchestrator.encedo.com "$N/sites-enabled/orchestrator.encedo.com"
    if nginx -t 2>/dev/null; then
        systemctl reload nginx
        log "nginx: reloaded (backup in $BK)"
    else
        nginx -t || true
        for b in "$BK"/*; do [ -f "$b" ] && cp -p "$b" "$N/$(basename "$b" | tr _ /)"; done
        [ -n "$NEW" ] && rm -f $NEW
        log "nginx: test failed, previous configs restored"; exit 1
    fi
}

deploy_app() {
    log "app: building $IMAGE"
    docker build -t "$IMAGE:new" "$REPO"
    OLD=$(docker ps -aq -f "name=^$NAME$" || true)
    [ -n "$OLD" ] && docker rename "$NAME" "$NAME-old" && docker stop "$NAME-old" >/dev/null
    docker run -d --name "$NAME" --restart unless-stopped -p "$PORT:8090" \
        --read-only --cap-drop ALL --security-opt no-new-privileges:true --memory 256m \
        -e KO_ORIGIN="$ORIGIN" -e KO_TRIAL="$TRIAL" -e KO_GATE=on "$IMAGE:new" >/dev/null
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if curl -fsS "http://$PORT/healthz" >/dev/null 2>&1; then
            [ -n "$OLD" ] && docker rm "$NAME-old" >/dev/null
            docker tag "$IMAGE:new" "$IMAGE:current"
            log "app: running on $PORT, origin $ORIGIN, trial $TRIAL"; return
        fi
        sleep 1
    done
    log "app: the new container does not answer, starting the previous one"
    docker logs --tail 30 "$NAME" || true
    docker rm -f "$NAME" >/dev/null
    [ -n "$OLD" ] && docker rename "$NAME-old" "$NAME" && docker start "$NAME" >/dev/null
    exit 1
}

case "${1:-all}" in
    nginx) deploy_nginx ;;
    app)   deploy_app ;;
    all)   deploy_nginx; deploy_app ;;
    *) echo "usage: $0 [all|nginx|app]"; exit 2 ;;
esac
