#ifndef EDDP_SESSION_HPP
#define EDDP_SESSION_HPP

#include "eddp_protocol.hpp"
#include "essu_session.hpp"

namespace eddp {

class session_handler_proxy {
public:
    session_handler_proxy(session_handler &_handler) : handler(_handler) {}

public:
    inline void add_known_node(const node_info_type &node_info);
    inline noheap::monotonic_array<node_info_type,
                                   max_session_number * max_session_number>
                                  get_known_nodes() const;
    inline essu::session_handler &get_essu_session_handler() noexcept;
    inline const config_type     &get_config() const noexcept;

private:
    session_handler &handler;
};

struct session_info_type_extended : public session_info_type {
    friend class session;

protected:
    session_info_type_extended(
        const noise_handshake_context::noise_context_type::keypair_type &_local_keypair,
        const node_info_type &_self_node_info, const node_info_type &_remote_node_info,
        noise::noise_role role) noexcept
        : session_info_type(_self_node_info.get_id(), _remote_node_info.get_id(), role,
                            {}, _remote_node_info.public_key, {}, _local_keypair),
          self_node_info(_self_node_info), remote_node_info(_remote_node_info) {}
    session_info_type_extended(session_info_type_extended &&) = default;

protected:
    const node_info_type &self_node_info;
    const node_info_type &remote_node_info;
};
class session : private session_info_type_extended {
    friend class session_handler;

private:
    static constexpr std::size_t buffer_packets_size = 64;

public:
    session(session_handler_proxy _handler, node_info_type &_self_node_info,
            const node_info_type &_remote_node_info, noise::noise_role role);
    session(session &&other);
    ~session();

public:
    inline void        send_transit(essu::session_handler::packet_type_extended &&pckt);
    inline void        send(packet_type &&pckt);
    inline packet_type receive();

    inline void connect();

    inline bool is_established() const noexcept { return established; }

private:
    inline void send_node_info_s();
    inline void receive_node_info_s();

private:
    std::mutex              m;
    std::condition_variable cv;

    session_handler_proxy                                     handler;
    noheap::monotonic_array<packet_type, buffer_packets_size> buffer_received_packet;
    noheap::buffer_type<node_info_type, max_session_number * max_session_number>
                  buffer_received_node_info_s{};
    std::uint16_t current_essu_gateway_id{};
    bool          established{};
};

class session_handler {
    friend class session_handler_proxy;

public:
    using action_type = protocol_utils::base_action_type<essu::session_handler>;

public:
    inline session_handler(const log_handler       &handler,
                           const essu::config_type &_essu_config,
                           const config_type       &_eddp_config) noexcept;

public:
    inline void listen();

    inline void     create_session(std::uint64_t id);
    inline void     delete_session(std::uint64_t id);
    inline session &get_session(std::uint64_t id);

public:
    inline void add_known_node(const node_info_type &node_info);
    inline noheap::monotonic_array<node_info_type,
                                   max_session_number * max_session_number>
        get_known_nodes() const;

    inline action_type &get_protocol_action() noexcept;

private:
    log_handler::proxy log;

private:
    mutable std::shared_mutex m;
    essu::session_handler     essu_session_handler;
    const config_type        &config;
    node_info_type            self_node_info;
    noheap::monotonic_array<node_info_type, max_session_number * max_session_number>
        buffer_local_node_info_s;
    noheap::monotonic_placement_new_array<session, max_session_number> buffer_session_s;
    noheap::monotonic_placement_new_array<
        std::pair<std::uint64_t, std::reference_wrapper<session>>,
        max_session_number * essu::max_session_number>
        buffer_transit_binding;
};
} // namespace eddp
eddp::session::session(session_handler_proxy _handler, node_info_type &_self_node_info,
                       const node_info_type &_remote_node_info, noise::noise_role role)
    : session_info_type_extended(session_handler_proxy(_handler).get_config().keypair,
                                 _self_node_info, _remote_node_info, role),
      handler(_handler) {
    current_essu_gateway_id = handler.get_essu_session_handler().register_new_session(
        remote_node_info.incoming_essu_endpoint_info);
    if (!current_essu_gateway_id)
        throw session_error("Does not exist gateway to remote node.");
}
eddp::session::session(session &&other)
    : session_info_type_extended(std::move(other)), handler(other.handler) {
    buffer_received_packet      = std::move(other.buffer_received_packet);
    buffer_received_node_info_s = std::move(other.buffer_received_node_info_s);
    established                 = other.established;
}
eddp::session::~session() {
    handler.get_essu_session_handler().delete_registered_session(current_essu_gateway_id);
}
void eddp::session::send_transit(essu::session_handler::packet_type_extended &&pckt) {
    pckt.session_info_id = current_essu_gateway_id;
    handler.get_essu_session_handler().push_packet(std::move(pckt));
}
void eddp::session::send(packet_type &&pckt) {
    essu::session_handler::packet_type_extended dst_pckt;
    {
        std::unique_lock<decltype(m)> lock_m(m);
        protocol::prepare(*this, pckt, dst_pckt);
    }
    send_transit(std::move(dst_pckt));
}
eddp::packet_type eddp::session::receive() {
    std::unique_lock<decltype(m)> lock_m(m);
    cv.wait(lock_m, [this] { return this->buffer_received_packet.size(); });

    return buffer_received_packet.pop_front();
}
void eddp::session::connect() {
    std::unique_lock<decltype(m)> lock_m(m);
    protocol::start_handshake(*this);

    lock_m.unlock();
    if (protocol::needs_to_send(*this)) {
        send({});
        (void) receive();
        send({});

        send_node_info_s();
        receive_node_info_s();
    } else {
        (void) receive();
        send({});
        (void) receive();

        receive_node_info_s();
        send_node_info_s();
    }
    lock_m.lock();

    protocol::stop_handshake(*this);
    established = true;
}
void eddp::session::send_node_info_s() {
    packet_type pckt;
    noheap::buffer_discrete_getting<
        noheap::buffer_bytes_type<
            sizeof(decltype(handler.get_known_nodes()))
                + noheap::buffer_size<typename mldsa_wrapper::buffer_signature_type>,
            noheap::rbyte>,
        noheap::buffer_bytes_type<payload_data_size, noheap::rbyte>>
                   buffer_sign_data;
    decltype(auto) buffer_node_info_s = handler.get_known_nodes();
    decltype(auto) config             = handler.get_config();

    try {
        try {
            mldsa_wrapper::sign_data(
                config.mldsa_keypair.priv,
                {reinterpret_cast<const noheap::rbyte *>(buffer_node_info_s.data()),
                 buffer_node_info_s.size()},
                {buffer_sign_data.get_buffer().data(), buffer_sign_data.size()});
        } catch (const noheap::runtime_error &excp) {
            throw session_error("Invalid MLDSA sign.");
        }
        while (buffer_sign_data.size()) {
            pckt.encapsulate_buffer_data(buffer_sign_data.get());
            send(std::move(pckt));
        }
    } catch (const base_error &excp) {
        throw session_error("Failed to request node_info_s: {}", excp.what());
    }
}
void eddp::session::receive_node_info_s() {
    noheap::buffer_discrete_setting<
        noheap::buffer_bytes_type<
            sizeof(buffer_received_node_info_s)
                + noheap::buffer_size<typename mldsa_wrapper::buffer_signature_type>,
            noheap::rbyte>,
        noheap::buffer_bytes_type<payload_data_size, noheap::rbyte>>
        buffer_sign_data;

    try {
        while (buffer_sign_data.size()) {
            packet_type pckt = receive();
            if (pckt.get_type() != packet_type::packet_type_enum::node_resolves)
                throw session_error(
                    "A received packet in order does not have node_resolves type.");
            buffer_sign_data.set(
                pckt.decapsulate_buffer_data<typename std::decay_t<
                    decltype(buffer_sign_data)>::buffer_discrete_type>());
        }

        try {
            noheap::buffer_bytes_type<sizeof(buffer_received_node_info_s), noheap::rbyte>
                buffer_node_info_s_bytes;
            mldsa_wrapper::sign_open(remote_node_info.mldsa_public_key,
                                     buffer_sign_data.get_buffer(),
                                     buffer_node_info_s_bytes);
            std::memcpy(buffer_received_node_info_s.data(), &buffer_node_info_s_bytes,
                        sizeof(buffer_received_node_info_s));
        } catch (const noheap::runtime_error &excp) {
            throw session_error("Invalid MLDSA validating.");
        }

        for (decltype(auto) node_info : buffer_received_node_info_s)
            if (!noheap::trivial_empty<node_info_type>::is(node_info))
                handler.add_known_node(node_info);
    } catch (const base_error &excp) {
        throw session_error("Failed to request node_info_s: {}", excp.what());
    }
}
eddp::session_handler::session_handler(const log_handler       &handler,
                                       const essu::config_type &_essu_config,
                                       const config_type       &_config) noexcept
    : log(handler.create_proxy({"EDDP_HANDLER"})),
      essu_session_handler(handler, _essu_config), config(_config) {
    self_node_info.public_key                  = config.keypair.pub;
    self_node_info.mldsa_public_key            = config.mldsa_keypair.pub;
    self_node_info.incoming_essu_endpoint_info = config.incoming_essu_endpoint_info;
    mldsa_wrapper::sign_data(
        config.mldsa_keypair.priv,
        {reinterpret_cast<const noheap::rbyte *>(self_node_info.public_key.data()),
         self_node_info.public_key.size()},
        self_node_info.public_key_sign);
    self_node_info.calculate_identity_hash();
}
void eddp::session_handler::listen() {
    while (buffer_session_s.size()) {
        while (essu_session_handler.has_received_packets()) {
            std::shared_lock<decltype(m)> m_run_lock(m);
            auto                          src_pckt = essu_session_handler.pop_packet();
            auto node_id = protocol::get_packet_node_id(src_pckt);
            auto it      = std::find_if(
                buffer_session_s.begin(), buffer_session_s.end(),
                [node_id](const auto &session) { return session.get_id() == node_id; });
            if (it == buffer_session_s.end()) {
                auto transit_binding_it = std::find_if(
                    buffer_transit_binding.begin(), buffer_transit_binding.end(),
                    [node_id](const auto &transit_binding) {
                        return transit_binding.first == node_id;
                    });
                if (transit_binding_it == buffer_transit_binding.end()) {
                    it = std::find_if(
                        buffer_session_s.begin(), buffer_session_s.end(),
                        [node_id](const auto &session) {
                            return std::find_if(
                                       session.buffer_received_node_info_s.begin(),
                                       session.buffer_received_node_info_s.end(),
                                       [node_id](const auto &node_info) {
                                           return node_info.get_id() == node_id;
                                       })
                                   != session.buffer_received_node_info_s.end();
                        });
                    if (it == buffer_session_s.end()
                        || buffer_transit_binding.size() == max_session_number) {
                        packet_type pckt{};
                        pckt.set_type(packet_type::packet_type_enum::node_invalid);
                        it->send(std::move(pckt));
                        continue;
                    }
                    buffer_transit_binding.emplace_back(node_id, *it);
                } else {
                    it = std::find_if(buffer_session_s.begin(), buffer_session_s.end(),
                                      [transit_binding_it](const auto &session) {
                                          return std::addressof(session)
                                                 == std::addressof(
                                                     transit_binding_it->second.get());
                                      });
                    if (it == buffer_session_s.end())
                        abort_invalid_state();
                }
                it->send_transit(std::move(src_pckt));
            } else {
                try {
                    std::unique_lock<decltype(it->m)> lock_it_m(it->m);
                    packet_type                       dst_pckt_first;
                    std::optional<packet_type>        dst_pckt_second_o;

                    if (protocol::try_handle(*it, dst_pckt_first, dst_pckt_second_o,
                                             src_pckt)) {
                        // Adds one(possible two) packet to buffer of received packets.
                        it->buffer_received_packet.push_back(dst_pckt_first);
                        if (dst_pckt_second_o.has_value())
                            it->buffer_received_packet.push_back(
                                dst_pckt_second_o.value());
                        it->cv.notify_one();
                        break;
                    }
                } catch (const protocol_error &excp) {
                    log.error("{}: {}", it->get_destination_id(), excp.what());
                    delete_session(it->get_id());
                }
            }
        }
        for (decltype(auto) session_info_id :
             essu_session_handler.get_registered_session_s())
            if (!essu_session_handler.is_established(session_info_id))
                essu_session_handler.push_packet({{}, session_info_id});
    }
}

void eddp::session_handler::create_session(std::uint64_t id) {
    std::unique_lock<decltype(m)> m_run_lock(m);
    const auto                    it =
        std::find_if(buffer_local_node_info_s.begin(), buffer_local_node_info_s.end(),
                     [id](const auto &node_info) { return id == node_info.get_id(); });
    if (it == buffer_local_node_info_s.end())
        throw noheap::runtime_error("Invalid node id.");
    else if (buffer_session_s.size() == max_session_number)
        throw noheap::runtime_error("Sessions number has been reached max value.");

    buffer_session_s.emplace_back(*this, self_node_info, *it,
                                  noise::noise_role::INITIATOR);
}
void eddp::session_handler::delete_session(std::uint64_t id) {
    std::unique_lock<decltype(m)> m_run_lock(m);
    const auto it = std::find_if(buffer_session_s.begin(), buffer_session_s.end(),
                                 [id](const auto &session_info) {
                                     return id == session_info.get_destination_id();
                                 });
    if (it == buffer_session_s.end())
        throw noheap::runtime_error("Invalid node id.");

    buffer_session_s.erase(it);
}
eddp::session &eddp::session_handler::get_session(std::uint64_t id) {
    std::shared_lock<decltype(m)> m_run_lock(m);
    const auto it = std::find_if(buffer_session_s.begin(), buffer_session_s.end(),
                                 [id](const auto &session_info) {
                                     return id == session_info.get_destination_id();
                                 });
    if (it == buffer_session_s.end())
        throw noheap::runtime_error("Invalid node id.");

    return *it;
}
void eddp::session_handler::add_known_node(const node_info_type &node_info) {
    std::unique_lock<decltype(m)> lock_m(m);
    if (buffer_local_node_info_s.size() == max_session_number)
        throw noheap::runtime_error("Nodes info number has been reached max value.");
    buffer_local_node_info_s.push_back(node_info);
    essu_session_handler.add_endpoint_info(
        (buffer_local_node_info_s.end() - 1)->incoming_essu_endpoint_info);
}
noheap::monotonic_array<eddp::node_info_type,
                        eddp::max_session_number * eddp::max_session_number>
    eddp::session_handler::get_known_nodes() const {
    std::shared_lock<decltype(m)> lock_m(m);
    return buffer_local_node_info_s;
}
eddp::session_handler::action_type &
    eddp::session_handler::get_protocol_action() noexcept {
    return dynamic_cast<action_type &>(essu_session_handler);
}
void eddp::session_handler_proxy::add_known_node(const node_info_type &node_info) {
    handler.add_known_node(node_info);
}
noheap::monotonic_array<eddp::node_info_type,
                        eddp::max_session_number * eddp::max_session_number>
    eddp::session_handler_proxy::get_known_nodes() const {
    return handler.get_known_nodes();
}
essu::session_handler &eddp::session_handler_proxy::get_essu_session_handler() noexcept {
    return handler.essu_session_handler;
}
const eddp::config_type &eddp::session_handler_proxy::get_config() const noexcept {
    return handler.config;
}
#endif
