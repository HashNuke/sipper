defmodule TrunkExample.OwnerTest do
  use ExUnit.Case, async: true
  alias Sipper.Message
  alias TrunkExample.Owner

  @ip {127, 0, 0, 1}
  setup do
    ua = start_supervised!({Sipper, admin: self(), account: [aor: "sip:600@127.0.0.1"]})
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    %{ua: ua, s: s, port: port, uri: "sip:601@127.0.0.1:#{port}"}
  end

  test "retain previews per fork and release exactly once at hangup", c do
    {owner, ref, client, invite} = originate(c)

    for leg <- ["a", "b"] do
      reply(c, client, invite, 183, leg, leg)

      assert_receive {:trunk, ^ref, {:description, ^leg, :preview, {"application/sdp", ^leg}}},
                     500
    end

    reply(c, client, invite, 200, "b", "b")
    assert {^client, %{method: "ACK"}} = packet(c)
    assert_receive {:trunk, ^ref, {:connected, "b", {"application/sdp", "b"}}}, 500
    Owner.hangup(owner)
    assert_receive {:trunk, ^ref, {:release, :local}}, 500
    assert {^client, %{method: "BYE"} = bye} = packet(c)
    :ok = :gen_udp.send(c.s, @ip, client, Message.encode(Message.response(bye, 200, "OK")))
    assert_receive {:trunk, ^ref, {:settled, :local, {:bye, :confirmed, _}}}, 500
    refute_received {:trunk, ^ref, {:release, _}}
  end

  for {status, reason} <- [{486, :busy}, {603, :declined}, {408, :timeout}] do
    @tag status: status, reason: reason
    test "map #{status} to #{reason} and stop without redial", c do
      {owner, ref, client, invite} = originate(c)
      down = Process.monitor(owner)
      reply(c, client, invite, c.status, "a", nil)
      assert {^client, %{method: "ACK"}} = packet(c)
      reason = c.reason
      assert_receive {:trunk, ^ref, {:release, ^reason}}, 500
      assert_receive {:trunk, ^ref, {:settled, ^reason, :final_acked}}, 500
      assert_receive {:DOWN, ^down, :process, ^owner, :normal}, 500
      assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
    end
  end

  test "account loss releases once with uncertain wire cleanup", c do
    {_, ref, _, _} = originate(c)
    Process.exit(c.ua, :kill)
    assert_receive {:trunk, ^ref, {:release, :account_lost}}, 500
    assert_receive {:trunk, ^ref, {:settled, :account_lost, :unconfirmed}}, 500
    refute_receive {:trunk, ^ref, _}, 100
  end

  test "rejection requires no subsequent call events", c do
    start_supervised!({Owner, {c.ua, self(), {:outbound, c.uri, ""}}})
    assert_receive {:trunk, ref, :prepared}, 500
    assert_receive {:trunk, ^ref, {:settled, {:failed, _}, :no_request}}, 500
    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
  end

  test "assign an incoming owner, reserve before answer, release on remote BYE", c do
    {:ok, target} = Sipper.listen(c.ua, self(), {@ip, c.port})

    request =
      Message.request("INVITE", "sip:600@127.0.0.1:#{target}")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:#{c.port};branch=z9hG4bKstart;rport")
      |> Message.add("From", "<#{c.uri}>;tag=a")
      |> Message.add("To", "<sip:600@127.0.0.1>")
      |> Message.add("CSeq", "1 INVITE")
      |> Message.add("Call-ID", "inbound-test")
      |> Message.add("Max-Forwards", "70")
      |> Message.add("Contact", "<#{c.uri}>")
      |> Message.set_body("offer", "application/sdp")

    :ok = :gen_udp.send(c.s, @ip, target, Message.encode(request))
    assert {_, %{status: 100}} = packet(c)
    assert_receive {:sipper_incoming, i, meta}, 500
    ref = Sipper.correlation(i)
    owner = start_supervised!({Owner, {c.ua, self(), {:incoming, i, meta}}})
    :ok = Sipper.assign(i, owner)
    assert_receive {:trunk, ^ref, {:reserve, {"application/sdp", "offer"}}}, 500
    Owner.accept(owner, "answer")
    assert {_, %{status: 200, body: "answer"} = final} = packet(c)

    for {method, seq} <- [{"ACK", 1}, {"BYE", 2}] do
      m =
        %{request | method: method, request_uri: Sipper.Dialog.remote_target(final)}
        |> Message.put("CSeq", "#{seq} #{method}")
        |> Message.put("Via", "SIP/2.0/UDP 127.0.0.1:#{c.port};branch=z9hG4bK#{method};rport")
        |> Message.put("To", Message.get(final, "To"))
        |> Message.set_body("")

      :ok = :gen_udp.send(c.s, @ip, target, Message.encode(m))
    end

    assert {_, %{status: 200}} = packet(c)
    assert_receive {:trunk, ^ref, :connected}, 500
    assert_receive {:trunk, ^ref, {:release, :remote}}, 500
    assert_receive {:trunk, ^ref, {:settled, :remote, :remote_bye}}, 500
  end

  test "cancel ringing without connecting and settle only after 487", c do
    {owner, ref, client, invite} = originate(c)
    reply(c, client, invite, 180, "ringing", nil)
    assert :ok = Owner.hangup(owner)
    assert_receive {:trunk, ^ref, {:release, :cancelled}}, 500
    assert {^client, %{method: "CANCEL"} = cancel} = packet(c)
    refute_received {:trunk, ^ref, {:settled, _, _}}
    reply(c, client, cancel, 200, "ringing", nil)
    reply(c, client, invite, 487, "ringing", nil)
    assert {^client, %{method: "ACK"}} = packet(c)
    assert_receive {:trunk, ^ref, {:settled, :cancelled, :cancelled}}, 500
    refute_received {:trunk, ^ref, {:connected, _, _}}
  end

  test "bounded admission withdrawal settles without a wire request", c do
    :sys.suspend(c.ua)

    try do
      start_supervised!({Owner, {c.ua, self(), {:outbound, c.uri, "offer"}}})
      assert_receive {:trunk, ref, :prepared}, 500
      assert_receive {:trunk, ^ref, {:settled, :withdrawn, :no_request}}, 1800
    after
      :sys.resume(c.ua)
    end

    assert {:error, :timeout} = :gen_udp.recv(c.s, 0, 100)
  end

  @spec originate(map()) :: {pid(), reference(), :inet.port_number(), Message.t()}
  defp originate(c) do
    owner = start_supervised!({Owner, {c.ua, self(), {:outbound, c.uri, "offer"}}})
    assert_receive {:trunk, ref, :prepared}, 1000
    {client, invite} = packet(c)
    assert invite.method == "INVITE"
    {owner, ref, client, invite}
  end

  @spec reply(map(), :inet.port_number(), Message.t(), integer(), binary(), binary() | nil) :: :ok
  defp reply(c, client, invite, status, leg, body) do
    response =
      Message.response(invite, status, Message.reason_phrase(status), [{"Contact", "<#{c.uri}>"}])
      |> Message.put("To", Message.get(invite, "To") <> ";tag=" <> leg)

    response = if body, do: Message.set_body(response, body, "application/sdp"), else: response
    :gen_udp.send(c.s, @ip, client, Message.encode(response))
  end

  @spec packet(map()) :: {:inet.port_number(), Message.t()}
  defp packet(c) do
    assert {:ok, {@ip, client, raw}} = :gen_udp.recv(c.s, 0, 1000)
    {client, Message.parse!(raw)}
  end
end
