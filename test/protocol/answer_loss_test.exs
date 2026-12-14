defmodule Sipper.Protocol.AnswerLossTest do
  use ExUnit.Case, async: true
  alias Sipper.{Error, Message}
  @ip {127, 0, 0, 1}
  @mime "application/sdp"
  setup do
    {:ok, s} = :gen_udp.open(0, [:binary, ip: @ip, active: false])
    {:ok, p} = :inet.port(s)
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:caller@127.0.0.1", next_hop: {@ip, p}])
    ep = :sys.get_state(ua).endpoint
    target = "sip:callee@127.0.0.1:#{p}"

    {:ok, call} =
      Sipper.submit_call(Sipper.prepare_call(ua), target, [offer: "initial", update: true], 1000)

    {:ok, {@ip, src, raw}} = :gen_udp.recv(s, 0, 500)
    inv = Message.parse!(raw)
    c = %{s: s, ua: ua, ep: ep, target: target, inv: inv, src: src, call: call}

    final =
      inv
      |> Message.response(200, "OK", [
        {"Contact", "<#{target}>"},
        {"Allow", "INVITE, BYE, UPDATE"}
      ])
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=a")
      |> Message.set_body("answer", @mime)

    wire(c, final)
    assert %{method: "ACK"} = packet(c)
    assert_receive {:sipper_call, ^call, {:connected, "a"}}, 500
    c
  end

  for method <- ["UPDATE", "INVITE"] do
    @tag method: method
    test "lost answer to #{method} after peer receives 200", c do
      call = c.call
      req = incoming(c, 1, "peer-offer") |> Message.put_first("CSeq", "1 #{c.method}")
      wire(c, %{req | method: c.method})
      if c.method == "INVITE", do: assert(%{status: 100} = packet(c))
      assert_receive {:sipper_call, ^call, {:offer, "a", x, _, _, _}}, 500
      Process.unlink(c.ua)
      :ok = :sys.suspend(c.ep)

      worker =
        Task.async(fn ->
          :sys.replace_state(c.ep, fn state ->
            receive do
              {:"$gen_call", from, {:answer_change, _, _, _, _} = command} ->
                {:reply, {:ok, _}, next} = Sipper.Endpoint.handle_call(command, from, state)
                next
            after
              1000 -> raise "missing change"
            end
          end)

          assert %{status: 200, body: "chosen-answer"} = packet(c)
          Process.exit(c.ua, :kill)
        end)

      result = Sipper.answer(call, x, "chosen-answer")
      assert Task.await(worker)
      assert {:error, %Error{kind: :admission_unknown, stage: :negotiate}} = result
    end
  end

  @spec incoming(map(), pos_integer(), :none | binary()) :: Message.t()
  defp incoming(ctx, n, body) do
    target = String.replace(ctx.target, "callee", "changed#{n}")

    req =
      Message.request("UPDATE", "sip:caller@127.0.0.1:#{ctx.src}")
      |> Message.add(
        "Via",
        "SIP/2.0/UDP 127.0.0.1:#{elem(:inet.port(ctx.s), 1)};branch=z9hG4bKpeer#{n};rport"
      )
      |> Message.add("To", Message.get(ctx.inv, "From"))
      |> Message.add("From", Message.get(ctx.inv, "To") <> ";tag=a")
      |> Message.add("Call-ID", Message.call_id(ctx.inv))
      |> Message.add("CSeq", "#{n} UPDATE")
      |> Message.add("Contact", "<#{target}>")
      |> Message.add("Max-Forwards", "70")

    if body == :none, do: req, else: Message.set_body(req, body, @mime)
  end

  @spec packet(map()) :: Message.t()
  defp packet(ctx) do
    assert {:ok, {@ip, _, raw}} = :gen_udp.recv(ctx.s, 0, 1000)
    Message.parse!(raw)
  end

  @spec wire(map(), Message.t()) :: :ok
  defp wire(ctx, msg), do: :ok = :gen_udp.send(ctx.s, @ip, ctx.src, Message.encode(msg))
end
