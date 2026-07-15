FROM cowrie/cowrie:3.0.0

USER root

COPY --chown=cowrie:cowrie cowrie.cfg /cowrie/cowrie-git/cowrie.cfg
COPY --chmod=755 entrypoint.py /entrypoint.py

EXPOSE 2222
ENTRYPOINT ["/cowrie/cowrie-env/bin/python3", "/entrypoint.py"]
