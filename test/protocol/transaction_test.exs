defmodule Sipper.Protocol.TransactionTest do
  use ExUnit.Case, async: true

  alias Sipper.{Message, Transaction}

  test "a mismatched branch or CSeq method cannot change a client transaction" do
    tx = Transaction.client(invite("INVITE", 101))

    other_branch =
      Message.put(Message.response(tx.request, 200, "OK"), "Call-ID", "other")
      |> map_via_branch("z9hG4bK-other")

    assert {^tx, []} = Transaction.receive_response(tx, other_branch)

    wrong_method = Message.put(Message.response(tx.request, 200, "OK"), "CSeq", "101 OPTIONS")
    assert {^tx, []} = Transaction.receive_response(tx, wrong_method)
  end

  test "Timer B expires only in Calling, not after a provisional response" do
    tx = Transaction.client(invite("INVITE", 102))
    assert tx.timers.b == 32_000

    {proceeding, [{:deliver, provisional}]} =
      Transaction.receive_response(tx, Message.response(tx.request, 180, "Ringing"))

    assert provisional.status == 180
    assert proceeding.state == :proceeding
    refute Map.has_key?(proceeding.timers, :b)

    assert {^proceeding, []} = Transaction.timer(proceeding, :b)
  end

  test "Timer D is at least 32 seconds on UDP and zero on a reliable transport" do
    tx = Transaction.client(invite("INVITE", 103))

    {completed, effects} =
      Transaction.receive_response(tx, Message.response(tx.request, 486, "Busy Here"))

    assert completed.state == :completed
    assert completed.timers.d >= 32_000
    assert Enum.any?(effects, &match?({:send_ack, _}, &1))

    reliable = Transaction.client(invite("INVITE", 104), reliable: true)

    {completed, _} =
      Transaction.receive_response(reliable, Message.response(reliable.request, 486, "Busy Here"))

    assert completed.timers.d == 0
  end

  test "server matching requires branch, sent-by and the original method" do
    register = request("REGISTER", 105)
    tx = Transaction.server(register)

    assert Transaction.matches_server?(tx, register)

    options = %{request("OPTIONS", 105) | headers: register.headers}
    refute Transaction.matches_server?(tx, options)

    elsewhere =
      Map.put(
        register,
        :headers,
        replace_header(register.headers, "Via", "SIP/2.0/UDP 127.0.0.1:5099;branch=z9hG4bK-105")
      )

    refute Transaction.matches_server?(tx, elsewhere)
  end

  test "RFC 6026 server Accepted absorbs INVITE retransmissions and delivers ACKs" do
    invite = invite("INVITE", 106)
    tx = Transaction.server(invite)

    {accepted, [{:send_response, _}]} =
      Transaction.respond(tx, Message.response(invite, 200, "OK"))

    assert accepted.state == :accepted
    assert accepted.timers.l == 32_000

    assert {^accepted, []} = Transaction.receive_request(accepted, invite)

    ack = %{invite | method: "ACK"} |> Message.put("To", "<sip:600@127.0.0.1>;tag=uas")
    assert {^accepted, [{:deliver, ^ack}]} = Transaction.receive_request(accepted, ack)
  end

  test "RFC 4320 rejects provisional non-INVITE responses other than 100" do
    register = request("REGISTER", 107)
    tx = Transaction.server(register)

    assert {:error, :provisional_not_100} =
             Transaction.respond(tx, Message.response(register, 180, "Ringing"))

    assert {proceeding, [{:send_response, _}]} =
             Transaction.respond(tx, Message.response(register, 100, "Trying"))

    assert proceeding.state == :proceeding
  end

  test "a non-INVITE final response is delivered exactly once" do
    tx = Transaction.client(request("OPTIONS", 108))

    {completed, [{:deliver, response}]} =
      Transaction.receive_response(tx, Message.response(tx.request, 200, "OK"))

    assert response.status == 200

    assert {^completed, []} =
             Transaction.receive_response(completed, Message.response(tx.request, 200, "OK"))
  end

  test "CANCEL shares the INVITE branch and carries the CANCEL method" do
    invite = invite("INVITE", 109)
    cancel = Transaction.cancel_for(invite)

    assert cancel.method == "CANCEL"
    assert cancel.request_uri == invite.request_uri
    assert Message.top_via_branch(cancel) == Message.top_via_branch(invite)
    assert Message.get(cancel, "CSeq") == "109 CANCEL"
    assert Message.call_id(cancel) == Message.call_id(invite)
    assert cancel.body == ""
    refute Message.get(cancel, "Require")
  end

  test "an unrelated ACK cannot be delivered from server Accepted" do
    invite = invite("INVITE", 110)
    tx = Transaction.server(invite)
    {accepted, _} = Transaction.respond(tx, Message.response(invite, 200, "OK"))

    unrelated =
      Message.request("ACK", invite.request_uri)
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:5070;rport;branch=z9hG4bK-unrelated")
      |> Message.add("From", Message.get(invite, "From"))
      |> Message.add("To", Message.get(invite, "To"))
      |> Message.add("Call-ID", Message.call_id(invite))
      |> Message.add("CSeq", "110 ACK")

    assert {^accepted, []} = Transaction.receive_request(accepted, unrelated)
  end

  test "non-INVITE Timer E doubles to T2 and then stays at T2" do
    tx = Transaction.client(request("OPTIONS", 111), t1: 500, t2: 4_000, reliable: false)
    assert tx.timers.e == 500

    {tx, [{:send_request, _}]} = Transaction.timer(tx, :e)
    assert tx.timers.e == 1_000

    {tx, _} = Transaction.timer(tx, :e)
    assert tx.timers.e == 2_000

    {tx, _} = Transaction.timer(tx, :e)
    assert tx.timers.e == 4_000

    {tx, _} = Transaction.timer(tx, :e)
    assert tx.timers.e == 4_000
  end

  test "RFC 4320 100 Trying boundary follows capped Timer E doubling" do
    assert Sipper.Responder.trying_deadline(500, 4_000) == 3_500
    refute Sipper.Responder.trying_allowed?(3_499, false, 500, 4_000)
    assert Sipper.Responder.trying_allowed?(3_500, false, 500, 4_000)

    assert Sipper.Responder.trying_deadline(300, 4_000) == 4_500
    refute Sipper.Responder.trying_allowed?(4_499, false, 300, 4_000)
    assert Sipper.Responder.trying_allowed?(4_500, false, 300, 4_000)

    assert Sipper.Responder.trying_allowed?(0, true, 500, 4_000)
    assert Sipper.Responder.must_send_trying?(3_500, false, false, 500, 4_000)
    refute Sipper.Responder.must_send_trying?(3_500, true, false, 500, 4_000)
    refute Sipper.Responder.final_status_allowed?(408)
    assert Sipper.Responder.provisional_allowed?(100)
    refute Sipper.Responder.provisional_allowed?(180)
  end

  test "a server transaction does not send provisional or a different final after its final" do
    register = request("REGISTER", 112)
    tx = Transaction.server(register)

    {completed, [{:send_response, _}]} =
      Transaction.respond(tx, Message.response(register, 200, "OK"))

    assert {^completed, []} =
             Transaction.respond(completed, Message.response(register, 180, "Ringing"))

    assert {^completed, []} =
             Transaction.respond(completed, Message.response(register, 486, "Busy"))
  end

  test "RFC 6026 Accepted retransmits the TU's 2xx but no different final" do
    invite = invite("INVITE", 113)
    tx = Transaction.server(invite)
    {accepted, _} = Transaction.respond(tx, Message.response(invite, 200, "OK"))

    {^accepted, [{:send_response, retransmission}]} =
      Transaction.respond(accepted, Message.response(invite, 200, "OK"))

    assert retransmission.status == 200
    assert {^accepted, []} = Transaction.respond(accepted, Message.response(invite, 486, "Busy"))
  end

  @spec invite(binary(), integer()) :: Sipper.Message.t()
  defp invite(method, cseq) do
    request(method, cseq)
  end

  @spec request(binary(), integer()) :: Sipper.Message.t()
  defp request(method, cseq) do
    Message.request(method, "sip:600@127.0.0.1:15060")
    |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:5070;rport;branch=z9hG4bK-#{cseq}")
    |> Message.add("Max-Forwards", "70")
    |> Message.add("From", "<sip:sipper@127.0.0.1>;tag=local-#{cseq}")
    |> Message.add("To", "<sip:600@127.0.0.1:15060>")
    |> Message.add("Call-ID", "call-#{cseq}")
    |> Message.add("CSeq", "#{cseq} #{method}")
    |> Message.set_body("")
  end

  @spec map_via_branch(Sipper.Message.t(), binary()) :: Sipper.Message.t()
  defp map_via_branch(message, branch) do
    Message.put(message, "Via", "SIP/2.0/UDP 127.0.0.1:5070;rport;branch=#{branch}")
  end

  @spec replace_header([{binary(), binary()}], binary(), binary()) :: [{binary(), binary()}]
  defp replace_header(headers, name, value) do
    Enum.map(headers, fn
      {^name, _} -> {name, value}
      field -> field
    end)
  end
end
