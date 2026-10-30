#ifndef NET_HPP
#define NET_HPP

#include <boost/asio.hpp>
#include <shared_mutex>

#include "protocol_utils.hpp"
#include "utils.hpp"

namespace network {

using namespace boost;

class network_error : public noheap::runtime_error {
protected:
    using runtime_error::runtime_error;
};

template<protocol_utils::Derived_from_action Action>
class udp_stream;

template<typename T>
concept Udp_stream = std::same_as<T, udp_stream<typename T::action_type>>;

template<protocol_utils::Derived_from_action Action>
class udp_stream {
public:
    using basic_socket_type = asio::ip::udp;
    using socket_type       = basic_socket_type::socket;
    using action_type       = Action;
    using endpoint_type     = basic_socket_type::endpoint;
    using packet_type       = action_type::packet_type;

public:
    udp_stream(Action &_act, asio::io_context &io, asio::ip::port_type _port);
    udp_stream(udp_stream &&)      = delete;
    udp_stream(const udp_stream &) = delete;

    ~udp_stream();

public:
    inline decltype(auto) get_executor();
    inline decltype(auto) get_port() const;
    inline decltype(auto) is_running() const;
    void                  open(protocol_utils::address::ipv v);
    inline void           close();

private:
    void register_async_send();
    void register_async_receive(protocol_utils::address::ipv v);

    void handle_error(const system::error_code &ec);

private:
    mutable std::shared_mutex m;
    Action                   &act;
    socket_type               socket_v4;
    socket_type               socket_v6;

    protocol_utils::address::ipv       v;
    protocol_utils::address::port_type port;
    bool                               running;

    packet_type   receive_packet_v4, receive_packet_v6;
    endpoint_type receive_endpoint_v4, receive_endpoint_v6;
};

} // namespace network

template<protocol_utils::Derived_from_action Action>
network::udp_stream<Action>::udp_stream(Action &_act, asio::io_context &io,
                                        protocol_utils::address::port_type _port)
    : act(_act), socket_v4(io), socket_v6(io), port(_port), running(false) {
}
template<protocol_utils::Derived_from_action Action>
network::udp_stream<Action>::~udp_stream() {
    if (running)
        close();
}

template<protocol_utils::Derived_from_action Action>
decltype(auto) network::udp_stream<Action>::get_executor() {
    std::shared_lock<decltype(m)> m_lock(m);
    return socket_v4.get_executor();
}
template<protocol_utils::Derived_from_action Action>
decltype(auto) network::udp_stream<Action>::get_port() const {
    std::shared_lock<decltype(m)> m_lock(m);
    return port;
}
template<protocol_utils::Derived_from_action Action>
decltype(auto) network::udp_stream<Action>::is_running() const {
    std::shared_lock<decltype(m)> m_lock(m);
    return running;
}
template<protocol_utils::Derived_from_action Action>
void network::udp_stream<Action>::open(protocol_utils::address::ipv _v) {
    {
        const auto init_socket = [this](socket_type                       &socket,
                                        protocol_utils::address::ipv       v,
                                        protocol_utils::address::port_type port) {
            system::error_code ec;

            socket.open(v == protocol_utils::address::ipv::v4 ? asio::ip::udp::v4()
                                                              : asio::ip::udp::v6(),
                        ec);
            handle_error(ec);

            socket.set_option(typename socket_type::reuse_address(true));
            socket.set_option(typename socket_type::broadcast(false));

            socket.bind({v == protocol_utils::address::ipv::v4 ? asio::ip::udp::v4()
                                                               : asio::ip::udp::v6(),
                         port},
                        ec);
            handle_error(ec);
        };

        std::unique_lock<decltype(m)> m_lock(m);
        if (running)
            throw network_error("UDP stream is already opened..");

        v       = _v;
        running = true;

        if (v == protocol_utils::address::ipv::v4
            || v == protocol_utils::address::ipv::v4v6)
            init_socket(socket_v4, protocol_utils::address::ipv::v4, port);
        if (v == protocol_utils::address::ipv::v6
            || v == protocol_utils::address::ipv::v4v6)
            init_socket(socket_v6, protocol_utils::address::ipv::v6, port);
    }

    register_async_send();
    if (v == protocol_utils::address::ipv::v4 || v == protocol_utils::address::ipv::v4v6)
        register_async_receive(protocol_utils::address::ipv::v4);
    if (v == protocol_utils::address::ipv::v6 || v == protocol_utils::address::ipv::v4v6)
        register_async_receive(protocol_utils::address::ipv::v6);
}
template<protocol_utils::Derived_from_action Action>
void network::udp_stream<Action>::close() {
    std::unique_lock<decltype(m)> m_lock(m);
    if (!running)
        throw network_error("Failed to close udp stream.");

    if (v == protocol_utils::address::ipv::v4
        || v == protocol_utils::address::ipv::v4v6) {
        socket_v4.cancel();
        socket_v4.close();
    }
    if (v == protocol_utils::address::ipv::v6
        || v == protocol_utils::address::ipv::v4v6) {
        socket_v6.cancel();
        socket_v6.close();
    }
    running = false;
    act.set_error({"Does not exist executor."});
}

template<protocol_utils::Derived_from_action Action>
void network::udp_stream<Action>::register_async_send() {
    if (!is_running())
        return;
    else if (!act.is_valid())
        close();

    asio::post(socket_v4.get_executor(), [this] {
        try {
            // Performs init a packet base on TWrapper_packet protocol
            typename action_type::packet_type pckt;
            this->act.init_packet(pckt);

            // Sends the packet
            if (pckt.get_endpoint().address != protocol_utils::address::buffer_type{}) {
                system::error_code ec;
                auto               native_remote_endpoint = pckt.get_endpoint();
                asio::const_buffer buffer{pckt.data(), pckt.size()};
                endpoint_type      remote_endpoint{
                    protocol_utils::address::get_address_object(
                        native_remote_endpoint.address, native_remote_endpoint.v),
                    native_remote_endpoint.port};

                if (native_remote_endpoint.v == protocol_utils::address::ipv::v4)
                    this->socket_v4.send_to(buffer, remote_endpoint, 0, ec);
                else
                    this->socket_v6.send_to(buffer, remote_endpoint, 0, ec);

                handle_error(ec);
            }

            this->register_async_send();
        } catch (const noheap::runtime_error &excp) {
            this->act.set_error(excp);
            return;
        }
    });
}
template<protocol_utils::Derived_from_action Action>
void network::udp_stream<Action>::register_async_receive(protocol_utils::address::ipv v) {
    if (!is_running())
        return;
    else if (!act.is_valid())
        close();

    const auto handler = [this, v](system::error_code ec, std::size_t) {
        if (!this->act.is_valid())
            return;

        try {
            handle_error(ec);

            decltype(auto) pckt             = v == protocol_utils::address::ipv::v4
                                                  ? (this->receive_packet_v4)
                                                  : (this->receive_packet_v6);
            decltype(auto) receive_endpoint = v == protocol_utils::address::ipv::v4
                                                  ? (this->receive_endpoint_v4)
                                                  : (this->receive_endpoint_v6);

            // Handles the packet TWrapper_packet protocol
            pckt.set_endpoint(
                {v,
                 protocol_utils::address::get_address_bytes(receive_endpoint.address()),
                 receive_endpoint.port()});
            this->act.handle_packet(std::move(pckt));
            this->register_async_receive(v);
        } catch (const noheap::runtime_error &excp) {
            this->act.set_error(excp);
            return;
        };
    };

    // Waits for a new packet
    decltype(auto) socket =
        v == protocol_utils::address::ipv::v4 ? this->socket_v4 : this->socket_v6;
    decltype(auto) receive_packet = v == protocol_utils::address::ipv::v4
                                        ? this->receive_packet_v4
                                        : this->receive_packet_v6;
    socket.async_receive_from(
        asio::mutable_buffer{receive_packet.data(), receive_packet.size()},
        receive_endpoint_v4, 0, handler);
}

template<protocol_utils::Derived_from_action Action>
void network::udp_stream<Action>::handle_error(const system::error_code &ec) {
    if (!ec.value())
        return;

    throw network_error("{}", ec.message());
}
#endif
