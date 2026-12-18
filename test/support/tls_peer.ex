defmodule Sipper.Test.TLSPeer do
  @moduledoc false
  # Minimal TLS SIP peer for integration tests. It records parsed requests,
  # application bytes received after a successful handshake and failed
  # handshakes.

  alias Sipper.Message

  @type handler :: (Message.t() -> Message.t() | [Message.t()] | nil)
  @type t :: %{pid: pid(), port: :inet.port_number(), certfile: binary(), keyfile: binary()}

  @spec generate_cert(binary(), binary(), binary() | [binary()], keyword()) ::
          {binary(), binary(), binary()}
  def generate_cert(dir, common_name, dns_name, opts \\ []) do
    uri_names = Keyword.get(opts, :uri_names, List.wrap(dns_name))
    dns_names = Keyword.get(opts, :dns_names, List.wrap(dns_name))

    san =
      (Enum.map(uri_names, &"URI:sip:#{&1}") ++ Enum.map(dns_names, &"DNS:#{&1}"))
      |> Enum.join(",")

    eku = Keyword.get(opts, :extended_key_usage, "serverAuth")

    validity =
      case {Keyword.get(opts, :not_before), Keyword.get(opts, :not_after)} do
        {nil, nil} -> ["-days", "1"]
        {before, after_date} -> ["-not_before", before, "-not_after", after_date]
      end

    File.mkdir_p!(dir)
    ca_key = Keyword.get(opts, :ca_key, Path.join(dir, "ca.key"))
    ca_cert = Keyword.get(opts, :ca_cert, Path.join(dir, "ca.pem"))
    key = Path.join(dir, "key.pem")
    csr = Path.join(dir, "server.csr")
    cert = Path.join(dir, "cert.pem")
    ext = Path.join(dir, "server.ext")

    unless Keyword.has_key?(opts, :ca_cert) do
      {_output, 0} =
        System.cmd(
          "openssl",
          [
            "req",
            "-x509",
            "-newkey",
            Keyword.get(opts, :key_algorithm, "rsa:2048"),
            "-nodes",
            "-keyout",
            ca_key,
            "-out",
            ca_cert,
            "-days",
            "1",
            "-subj",
            "/CN=Sipper Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign"
          ],
          stderr_to_stdout: true
        )
    end

    {_output, 0} =
      System.cmd(
        "openssl",
        [
          "req",
          "-newkey",
          Keyword.get(opts, :key_algorithm, "rsa:2048"),
          "-nodes",
          "-keyout",
          key,
          "-out",
          csr,
          "-subj",
          "/CN=#{common_name}"
        ],
        stderr_to_stdout: true
      )

    File.write!(
      ext,
      if(san == "", do: "", else: "subjectAltName=#{san}\n") <>
        "basicConstraints=critical,CA:FALSE\n" <>
        "keyUsage=critical,digitalSignature,keyEncipherment\n" <>
        "extendedKeyUsage=#{eku}\n" <> Keyword.get(opts, :extra_extension, "") <> "\n"
    )

    {_output, 0} =
      System.cmd(
        "openssl",
        [
          "x509",
          "-req",
          "-in",
          csr,
          "-CA",
          ca_cert,
          "-CAkey",
          ca_key,
          "-CAcreateserial",
          "-out",
          cert
        ] ++ validity ++ ["-extfile", ext],
        stderr_to_stdout: true
      )

    {cert, key, ca_cert}
  end

  @spec start(handler(), binary(), binary(), keyword()) :: t()
  def start(handler, certfile, keyfile, opts \\ []) do
    :ok = :ssl.start()

    verify = Keyword.get(opts, :verify, :verify_none)

    listen_opts = [
      :binary,
      active: false,
      reuseaddr: true,
      ip: {127, 0, 0, 1},
      certfile: certfile,
      keyfile: keyfile,
      versions: Keyword.get(opts, :versions, [:"tlsv1.3"]),
      verify: verify
    ]

    listen_opts =
      if verify == :verify_peer do
        listen_opts ++
          [cacertfile: Keyword.fetch!(opts, :cacertfile), fail_if_no_peer_cert: true]
      else
        listen_opts
      end

    listen_opts =
      Keyword.take(opts, [:ciphers, :supported_groups, :signature_algs]) ++ listen_opts

    port = Keyword.get(opts, :port, 0)
    {:ok, listen} = :ssl.listen(port, listen_opts)

    {:ok, {_ip, port}} = :ssl.sockname(listen)

    pid =
      spawn_link(fn ->
        serve(listen, handler, %{
          requests: [],
          bytes: 0,
          failures: 0,
          buffer: "",
          protocol: nil,
          cipher: nil,
          sni: nil,
          connections: 0,
          snis: [],
          close_after: Keyword.get(opts, :close_after, false),
          refuse_new: Keyword.get(opts, :refuse_new, false),
          closed_once: false
        })
      end)

    %{pid: pid, port: port, certfile: certfile, keyfile: keyfile}
  end

  @spec respond(t(), Message.t()) :: :ok
  def respond(peer, response) do
    send(peer.pid, {:respond, response})
    :ok
  end

  @spec requests(t()) :: [Message.t()]
  def requests(peer), do: call(peer, :requests)

  @spec bytes_received(t()) :: non_neg_integer()
  def bytes_received(peer), do: call(peer, :bytes)

  @spec handshake_failures(t()) :: non_neg_integer()
  def handshake_failures(peer), do: call(peer, :failures)

  @spec protocol(t()) :: atom() | nil
  def protocol(peer), do: call(peer, :protocol)

  @spec cipher(t()) :: map() | nil
  def cipher(peer), do: call(peer, :cipher)

  @spec sni(t()) :: binary() | nil
  def sni(peer), do: call(peer, :sni)

  @spec connections(t()) :: non_neg_integer()
  def connections(peer), do: call(peer, :connections)

  @spec snis(t()) :: [binary()]
  def snis(peer), do: call(peer, :snis)

  @spec stop(t()) :: :ok
  def stop(peer) do
    send(peer.pid, :stop)
    :ok
  end

  @spec call(t(), atom()) :: term()
  defp call(peer, key) do
    ref = make_ref()
    send(peer.pid, {key, self(), ref})

    receive do
      {^ref, value} -> value
    after
      1_000 -> nil
    end
  end

  @spec serve(term(), handler(), map()) :: :ok
  defp serve(listen, handler, state) do
    receive do
      {key, from, ref} ->
        send(from, {ref, reply(key, state)})
        serve(listen, handler, state)

      :stop ->
        :ssl.close(listen)
        :ok
    after
      0 ->
        case :ssl.transport_accept(listen, 50) do
          {:ok, transport_socket} ->
            case :ssl.handshake(transport_socket, 5_000) do
              {:ok, socket} ->
                maybe_close_listener(listen, state.refuse_new)
                state = connection_info(socket, state)
                session(socket, listen, handler, state)

              {:error, _reason} ->
                serve(listen, handler, %{state | failures: state.failures + 1})
            end

          {:error, :timeout} ->
            serve(listen, handler, state)

          {:error, :closed} ->
            :ok

          {:error, _reason} ->
            serve(listen, handler, state)
        end
    end
  end

  @spec maybe_close_listener(term(), boolean()) :: :ok
  defp maybe_close_listener(listen, true), do: :ssl.close(listen)
  defp maybe_close_listener(_, false), do: :ok

  @spec connection_info(term(), map()) :: map()
  defp connection_info(socket, state) do
    info =
      case :ssl.connection_information(socket, [:protocol, :selected_cipher_suite]) do
        {:ok, info} -> info
        _other -> []
      end

    sni =
      case :ssl.connection_information(socket, [:sni_hostname]) do
        {:ok, [sni_hostname: sni]} -> to_string(sni)
        _other -> nil
      end

    %{
      state
      | protocol: info[:protocol],
        cipher: info[:selected_cipher_suite],
        sni: sni,
        connections: state.connections + 1,
        snis: if(sni, do: [sni | state.snis], else: state.snis)
    }
  end

  @spec session(term(), term(), handler(), map()) :: :ok
  defp session(socket, listen, handler, state) do
    receive do
      {:respond, response} ->
        :ok = :ssl.send(socket, Message.encode(response))
        session(socket, listen, handler, state)

      {key, from, ref} ->
        send(from, {ref, reply(key, state)})
        session(socket, listen, handler, state)

      :stop ->
        :ssl.close(socket)
        :ssl.close(listen)
        :ok
    after
      0 ->
        case :ssl.recv(socket, 0, 50) do
          {:ok, data} ->
            state = %{state | bytes: state.bytes + byte_size(data)}
            consume(socket, listen, handler, state.buffer <> data, state)

          {:error, :timeout} ->
            session(socket, listen, handler, state)

          {:error, _reason} ->
            :ssl.close(socket)
            serve(listen, handler, %{state | buffer: ""})
        end
    end
  end

  @spec consume(term(), term(), handler(), binary(), map()) :: :ok
  defp consume(socket, listen, handler, buffer, state) do
    case Message.parse(buffer, framing: :stream) do
      {:ok, message, rest} ->
        state = %{state | requests: [message | state.requests]}
        reply = handler.(message)
        if reply, do: :ssl.send(socket, Enum.map(List.wrap(reply), &Message.encode/1))

        if state.close_after and not state.closed_once do
          :ssl.close(socket)
          serve(listen, handler, %{state | buffer: "", closed_once: true})
        else
          consume(socket, listen, handler, rest, state)
        end

      {:incomplete, _needed} ->
        session(socket, listen, handler, %{state | buffer: buffer})

      {:error, _reason} ->
        :ssl.close(socket)
        serve(listen, handler, %{state | buffer: ""})
    end
  end

  @spec reply(atom(), map()) :: term()
  defp reply(:requests, state), do: Enum.reverse(state.requests)
  defp reply(:bytes, state), do: state.bytes
  defp reply(:failures, state), do: state.failures
  defp reply(:cipher, state), do: state.cipher
  defp reply(:protocol, state), do: state.protocol
  defp reply(:sni, state), do: state.sni
  defp reply(:connections, state), do: state.connections
  defp reply(:snis, state), do: Enum.reverse(state.snis)
  defp reply(_key, _state), do: nil
end
