package com.github.auties00.cobalt.pairing.http;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClient;
import com.github.auties00.cobalt.listener.WhatsAppListener;
import com.github.auties00.cobalt.listener.linked.LinkedListener;
import com.github.auties00.cobalt.wire.core.jid.Jid;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * {@link CompanionLinkBackend} backed by a live {@link LinkedWhatsAppClient}.
 */
public final class LiveCompanionLinkBackend implements CompanionLinkBackend {
    /**
     * The client wrapped by this backend.
     */
    private final LinkedWhatsAppClient client;

    /**
     * Creates the backend for the given client.
     *
     * @param client the client, not {@code null}
     * @throws NullPointerException if {@code client} is {@code null}
     */
    public LiveCompanionLinkBackend(LinkedWhatsAppClient client) {
        this.client = Objects.requireNonNull(client, "client cannot be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public boolean connected() {
        return client.isConnected();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Long phoneNumber() {
        var phone = client.store().accountStore().phoneNumber();
        return phone.isEmpty() ? null : phone.getAsLong();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public LinkedCompanionLinkResult linkByQr(String qr) {
        return client.linkCompanionByQr(qr);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<LinkedCompanionPairingRequest> pendingRequest() {
        return client.pendingCompanionPairingRequest();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public LinkedCompanionLinkResult linkByPairingCode(String code) {
        return client.linkCompanionByPairingCode(code);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public List<LinkedCompanion> companions(boolean refresh) {
        if (refresh) {
            client.refreshLinkedDevices();
        }
        return client.queryLinkedCompanions();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void unpair(Jid companion) {
        client.logoutCompanion(companion);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void addListener(WhatsAppListener listener) {
        client.addListener((LinkedListener) listener);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void removeListener(WhatsAppListener listener) {
        client.removeListener(listener);
    }
}
