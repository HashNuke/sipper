defmodule Sipper.Protocol.SipOutboundFlowsTest do
  use ExUnit.Case, async: false
  alias Sipper.{Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"

  setup do
    peer =
      Peer.start(fn req ->
        Message.response(req, 200, "OK", [
          {"Require", "outbound"},
          {"Contact", Message.get(req, "Contact")},
          {"Expires", Message.get(req, "Expires")}
        ])
      end)

    service = "sip:127.0.0.1:#{peer.port}"
    policy = [instance: @instance, flows: [{1, service}], mode: :required]

    %{
      peer: peer,
      policy: policy,
      account: [aor: "sip:user@127.0.0.1", registrar: service, outbound: policy]
    }
  end

  # The first snapshot triggers a passive socket drain before the
  # peer handles the second request.
  @spec assert_idle(Peer.t()) :: true
  defp assert_idle(peer) do
    _ = Peer.requests(peer)
    assert Peer.requests(peer) == []
  end

  # Startup validates configured policies before the supervisor retains
  # arguments. A command supplied later must also fail without losing the UA.
  @spec refuse_policy(keyword(), keyword()) :: :ok
  defp refuse_policy(account, policy) do
    opts = [admin: self(), account: Keyword.put(account, :outbound, policy)]
    assert {:error, %Error{stage: :admit, kind: :invalid_option}} = Sipper.start_link(opts)

    assert_raise ArgumentError, "invalid managed account configuration", fn ->
      Sipper.child_spec(opts)
    end

    {:ok, ua} = Sipper.start_link(account: account)

    assert {:error, %Error{stage: :admit, kind: :invalid_option}} =
             Sipper.register(ua, outbound: policy)

    assert Process.alive?(ua)
    :ok = Sipper.close(ua)
  end

  for input <- [
        :first,
        :second,
        :pin,
        ";%74ransport=tcp",
        ";transport=udp;%74ransport=tcp",
        ";%6daddr=127.0.0.1",
        ";ttl=4"
      ] do
    @tag edge2: true, input: input
    test "validate routing before parsing or pinning #{inspect(input)}", ctx do
      base = ctx.account[:registrar]
      bad = "sip:[" <> <<255>> <> "]"

      {flows, opts} =
        case ctx.input do
          :first ->
            {[{1, bad}], []}

          :second ->
            {[{1, base}, {2, bad}], []}

          :pin ->
            {[{1, "sip:edge.example.test:#{ctx.peer.port + 1}"}],
             [next_hop: {ctx.peer.ip, ctx.peer.port}]}

          suffix ->
            {[{1, base <> suffix}], []}
        end

      account = put_in(ctx.account, [:outbound, :flows], flows)

      if ctx.input in [:first, :second] do
        refuse_policy(ctx.account, account[:outbound])
      else
        {:ok, ua} = Sipper.start_link(account: account ++ opts)
        assert {:error, %Error{stage: :admit}} = Sipper.register(ua)
        assert Process.alive?(ua)
        :ok = Sipper.close(ua)
      end

      assert_idle(ctx.peer)
    end
  end

  @tag :edge2
  test "a provisioned proxy can include a user and escaped UDP transport", ctx do
    edge = String.replace(ctx.account[:registrar], "sip:", "sip:proxy@") <> ";%74ransport=%75dp"
    account = put_in(ctx.account, [:outbound, :flows], [{1, edge}])
    {:ok, ua} = Sipper.start_link(account: account)
    assert {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    assert [req] = Peer.requests(ctx.peer)
    assert req.request_uri == ctx.account[:registrar]
  end

  for change <- [
        :unconfigured,
        :manual,
        :disable,
        :id,
        :instance,
        :mode,
        :empty,
        :duplicate,
        :unknown,
        :malformed
      ] do
    @tag change: change
    test "reject #{change} before sending a REGISTER", ctx do
      policy = ctx.policy

      {config, opts} =
        case ctx.change do
          :unconfigured ->
            {Keyword.delete(ctx.account, :outbound), [outbound: policy]}

          :manual ->
            {ctx.account, [refresh: :manual]}

          :disable ->
            {ctx.account, [outbound: nil]}

          :id ->
            {ctx.account, [outbound: Keyword.put(policy, :flows, [{2, ctx.account[:registrar]}])]}

          :instance ->
            {ctx.account,
             [
               outbound:
                 Keyword.put(policy, :instance, String.replace_suffix(@instance, "ab", "cd"))
             ]}

          :mode ->
            {ctx.account, [outbound: Keyword.put(policy, :mode, :preferred)]}

          :empty ->
            {Keyword.put(ctx.account, :outbound, Keyword.put(policy, :flows, [])), []}

          :duplicate ->
            {Keyword.put(ctx.account, :outbound, policy ++ [mode: :preferred]), []}

          :unknown ->
            {Keyword.put(ctx.account, :outbound, policy ++ [foo: true]), []}

          :malformed ->
            {Keyword.put(ctx.account, :outbound, Keyword.put(policy, :mode, :other)), []}
        end

      if ctx.change in [:empty, :duplicate, :unknown, :malformed] do
        refuse_policy(ctx.account, config[:outbound])
      else
        {:ok, ua} = Sipper.start_link(account: config)
        assert {:error, %Error{kind: :invalid_option, stage: :admit}} = Sipper.register(ua, opts)
        :ok = Sipper.close(ua)
      end

      assert_idle(ctx.peer)
    end
  end

  for choice <- [:inherit, :explicit] do
    @tag choice: choice
    test "#{choice} selects automatic renewal for the approved edge", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account)
      opts = if ctx.choice == :inherit, do: [], else: [outbound: Enum.reverse(ctx.policy)]
      {:ok, b} = Sipper.register(ua, opts)
      assert_receive {:sipper_registration, ^b, {:registered, info}}, 500
      assert info.refresh == :auto
    end
  end

  for suffix <- [";x=%zz", ";x=bad value", ";=x", ";", "signed", "empty"] do
    @tag edge_hold: true, suffix: suffix
    test "refuse malformed account edge #{inspect(suffix)}", ctx do
      uri = ctx.account[:registrar]

      bad =
        case ctx.suffix do
          "signed" -> String.replace(uri, "127.0.0.1:", "127.0.0.1:+")
          "empty" -> String.replace(uri, "sip:", "sip:@")
          value -> uri <> value
        end

      refuse_policy(ctx.account, Keyword.put(ctx.policy, :flows, [{1, bad}]))
      assert_idle(ctx.peer)
    end
  end

  @tag :edge_hold
  test "reject improper edge lists at startup and on a running account", ctx do
    bad = Keyword.put(ctx.policy, :flows, [{1, ctx.account[:registrar]} | :tail])
    refuse_policy(ctx.account, bad)
    assert_idle(ctx.peer)
  end

  @ip {127, 0, 0, 1}
  @type edge :: {:gen_udp.socket(), binary()}
  @spec edge() :: edge()
  defp edge do
    {:ok, s} = :gen_udp.open(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(s)
    {s, "sip:127.0.0.1:#{port}"}
  end

  @spec register_edges([edge()], edge(), :required | :preferred) :: {pid(), Sipper.Binding.t()}
  defp register_edges(edges, {_, registrar}, mode) do
    flows = for {{_, uri}, id} <- Enum.with_index(edges, 1), do: {id, uri}
    policy = [instance: @instance, flows: flows, mode: mode]

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:user@127.0.0.1", registrar: registrar, outbound: policy]
      )

    {:ok, b} = Sipper.register(ua)
    {ua, b}
  end

  @type request :: {:gen_udp.socket(), :inet.port_number(), Message.t()}
  @spec request(edge()) :: request()
  defp request({s, _}) do
    assert {:ok, {@ip, src, raw}} = :gen_udp.recv(s, 0, 900)
    assert %{method: "REGISTER"} = req = Message.parse!(raw)
    {s, src, req}
  end

  @spec reply(request(), non_neg_integer(), [{binary(), binary()}]) :: :ok
  defp reply({s, src, req}, status, headers) do
    msg = Message.response(req, status, "Response", headers)
    :ok = :gen_udp.send(s, @ip, src, Message.encode(msg))
  end

  @spec grant(request(), non_neg_integer(), [{binary(), binary()}]) :: :ok
  defp grant({_, _, req} = packet, seconds, extra \\ [{"Require", "path, OuTbOuNd"}]) do
    reply(packet, 200, [
      {"Contact", Message.get(req, "Contact")},
      {"Expires", Integer.to_string(seconds)} | extra
    ])
  end

  test "per-flow activation precedes the earliest live aggregate and confirmed removal" do
    a = edge()
    b = edge()
    {ua, binding} = register_edges([a, b], a, :required)
    {_, _, one} = p = request(a)
    {_, _, two} = q = request(b)
    refute Message.call_id(one) == Message.call_id(two)
    assert two.request_uri == elem(a, 1)
    grant(p, 60)
    assert_receive {:sipper_registration, ^binding, event}, 500
    assert {:flow, 1, g1, :up} = event
    assert is_reference(g1)
    assert_receive {:sipper_registration, ^binding, {:registered, initial}}, 500
    grant(q, 120)
    assert_receive {:sipper_registration, ^binding, {:flow, 2, g2, :up}}, 500
    assert is_reference(g2) and g2 != g1
    assert_receive {:sipper_registration, ^binding, {:refreshed, info}}, 500
    assert info.expires_at_ms == initial.expires_at_ms
    assert info.generation > initial.generation
    assert :ok = Sipper.unregister(binding)

    for {edge, g, id} <- [{a, g1, 1}, {b, g2, 2}] do
      {_, _, remove} = r = request(edge)
      assert Message.get(remove, "Expires") == "0"
      reply(r, 200, [])
      assert_receive {:sipper_registration, ^binding, {:flow, ^id, ^g, :removed}}, 500
    end

    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua)
  end

  for mode <- [:required, :preferred], result <- [:unsupported, :rejected] do
    @tag mode: mode, result: result
    test "#{mode} settles #{result} before ending or ordinary fallback", ctx do
      a = edge()
      registrar = edge()
      {ua, binding} = register_edges([a], registrar, ctx.mode)
      {_, _, first} = packet = request(a)

      if ctx.result == :unsupported do
        grant(packet, 60, [{"Supported", "outbound"}, {"Require", "x-outbound"}])
        {_, _, zero} = removal = request(a)
        assert Message.get(zero, "Expires") == "0"
        assert Message.get(zero, "Contact") == Message.get(first, "Contact")
        assert Message.call_id(zero) == Message.call_id(first)
        assert {:error, :timeout} = :gen_udp.recv(elem(registrar, 0), 0, 50)
        reply(removal, 200, [])
      else
        reply(packet, 439, [])
      end

      if ctx.mode == :required do
        assert_receive {:sipper_registration, ^binding,
                        {:ended, {:failed, %Error{kind: :outbound_required}}}},
                       500
      else
        {_, _, ordinary} = reg = request(registrar)
        refute Message.get(ordinary, "Contact") =~ "reg-id"
        refute Message.get(ordinary, "Supported")
        grant(reg, 60, [])
        assert_receive {:sipper_registration, ^binding, {:registered, _}}, 500
        assert :ok = Sipper.unregister(binding)
        reply(request(registrar), 200, [])
        assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 500
      end

      assert :ok = Sipper.close(ua)
    end
  end

  test "439 on one edge preserves the sibling still awaiting its first grant" do
    a = edge()
    b = edge()
    {_, binding} = register_edges([a, b], a, :required)
    reply(request(a), 439, [])
    refute_receive {:sipper_registration, ^binding, {:ended, _}}, 80
    grant(request(b), 100)
    assert_receive {:sipper_registration, ^binding, {:registered, %{expires: 100}}}, 500
  end

  test "failed cleanup blocks ordinary fallback and leaves drain evidence" do
    a = edge()
    registrar = edge()
    {ua, binding} = register_edges([a], registrar, :preferred)
    grant(request(a), 60, [])
    reply(request(a), 500, [])
    assert_receive {:sipper_registration, ^binding, {:ended, {:removal_unconfirmed, _}}}, 500
    assert {:error, :timeout} = :gen_udp.recv(elem(registrar, 0), 0, 100)
    assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua)
  end

  test "removal during unsupported cleanup cannot start ordinary fallback" do
    a = edge()
    registrar = edge()
    {ua, binding} = register_edges([a], registrar, :preferred)
    grant(request(a), 60, [])
    cleanup = request(a)
    :ok = Sipper.unregister(binding)
    reply(cleanup, 200, [])
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 500
    assert {:error, :timeout} = :gen_udp.recv(elem(registrar, 0), 0, 100)
    assert :ok = Sipper.close(ua)
  end

  test "430 cannot authorize ordinary fallback" do
    a = edge()
    {_, binding} = register_edges([a], a, :preferred)
    reply(request(a), 430, [])

    assert_receive {:sipper_registration, ^binding,
                    {:ended, {:failed, %Error{kind: :sip_final, status: 430}}}},
                   500

    assert {:error, :timeout} = :gen_udp.recv(elem(a, 0), 0, 100)
  end

  for field <- ["Call-ID", "CSeq", "From"] do
    @tag field: field, neg_extra: true
    test "wrong #{field} does not authorize an outbound grant", ctx do
      a = edge()
      {_, binding} = register_edges([a], a, :required)
      {s, port, req} = p = request(a)

      value =
        case ctx.field do
          "CSeq" -> "777 REGISTER"
          "From" -> "<sip:user@127.0.0.1>;tag=foreign"
          "Call-ID" -> "foreign"
        end

      grant({s, port, Message.put_first(req, ctx.field, value)}, 60)
      refute_receive {:sipper_registration, ^binding, _}, 100
      grant(p, 120)
      assert_receive {:sipper_registration, ^binding, {:registered, %{expires: 120}}}, 500
    end
  end

  @tag :neg_extra
  test "an unrelated source does not establish a registered flow" do
    a = edge()
    {other, _} = edge()
    {_, binding} = register_edges([a], a, :required)
    {_, port, req} = p = request(a)
    grant({other, port, req}, 60)
    refute_receive {:sipper_registration, ^binding, _}, 100
    grant(p, 120)
    assert_receive {:sipper_registration, ^binding, {:registered, %{expires: 120}}}, 500
  end

  for order <- [:unsupported, :permanent] do
    @tag neg_extra: true, order: order
    test "permanent refusal and 439 settle with #{order} first and no downgrade", ctx do
      a = edge()
      b = edge()
      {_, binding} = register_edges([a, b], a, :preferred)
      first = request(a)
      second = request(b)
      reply(first, if(ctx.order == :unsupported, do: 439, else: 430), [])
      assert_receive {:sipper_registration, ^binding, {:flow, 1, _, {:down, _}}}, 500
      reply(second, if(ctx.order == :unsupported, do: 430, else: 439), [])

      assert_receive {:sipper_registration, ^binding, {:ended, {:failed, %Error{status: 430}}}},
                     500
    end
  end

  @tag :neg_extra
  test "renewal preserves the physical flow without another activation" do
    a = edge()
    {_, binding} = register_edges([a], a, :required)
    grant(request(a), 1)
    assert_receive {:sipper_registration, ^binding, {:flow, 1, g, :up}}, 500
    assert_receive {:sipper_registration, ^binding, {:registered, _}}, 500
    grant(request(a), 60)
    assert_receive {:sipper_registration, ^binding, event}, 500
    assert {:refreshed, %{generation: 2}} = event
    :ok = Sipper.unregister(binding)
    reply(request(a), 200, [])
    assert_receive {:sipper_registration, ^binding, {:flow, 1, ^g, :removed}}, 500
  end

  @tag :neg_holds
  test "coincident edge addresses use different UDP associations" do
    a = edge()
    {ua, b} = register_edges([a, a], a, :required)
    {_, src, one} = p = request(a)
    {_, other, two} = q = request(a)
    refute src == other
    refute Message.get(one, "Contact") == Message.get(two, "Contact")
    grant(p, 60)
    grant(q, 60)
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    :ok = Sipper.unregister(b)
    for _ <- 1..2, do: reply(request(a), 200, [])
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua)
  end

  for mode <- [:preferred, :required], evidence <- [:bare, :missing_expiry, :positive] do
    @tag neg_holds: true, mode: mode, evidence: evidence
    test "#{mode} verifies unsupported #{evidence} cleanup before downgrade", ctx do
      a = edge()
      registrar = edge()
      {ua, b} = register_edges([a], registrar, ctx.mode)
      {_, _, req} = p = request(a)
      bare = Message.get(req, "Contact") |> String.split(">") |> hd() |> Kernel.<>(">")

      case ctx.evidence do
        :bare -> reply(p, 200, [{"Contact", bare}, {"Expires", "60"}])
        :missing_expiry -> reply(p, 200, [{"Contact", Message.get(req, "Contact")}])
        :positive -> grant(p, 60, [])
      end

      {_, _, zero} = removal = request(a)
      assert Message.get(zero, "Expires") == "0"
      reply(removal, 200, [{"Contact", bare}, {"Expires", "60"}])
      assert_receive {:sipper_registration, ^b, {:ended, result}}, 500

      if ctx.mode == :preferred do
        assert {:removal_unconfirmed, _} = result
      else
        assert {:failed, %Error{kind: :outbound_required}} = result
      end

      assert {:error, :timeout} = :gen_udp.recv(elem(registrar, 0), 0, 100)
      assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua)
    end
  end

  for order <- [:positive, :negative] do
    @tag neg_holds: true, order: order
    test "retirement retains crossing #{order} while unsupported cleanup settles", ctx do
      a = edge()
      b = edge()
      {ua, binding} = register_edges([a, b], a, :preferred)
      grant(request(a), 60, [])
      initial = request(b)
      cleanup = request(a)
      :ok = Sipper.unregister(binding)

      if ctx.order == :positive do
        grant(initial, 60)
        Process.sleep(40)
        reply(cleanup, 200, [])
        {_, _, zero} = r = request(b)
        assert Message.get(zero, "Expires") == "0"
        reply(r, 200, [])
      else
        reply(cleanup, 200, [])
        assert_receive {:sipper_registration, ^binding, {:flow, 1, _, :removed}}, 500
        reply(initial, 430, [])
      end

      assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 500
      assert :ok = Sipper.close(ua)
    end
  end

  @tag :neg_holds
  test "first rejection on a sibling is not a failed renewal" do
    a = edge()
    b = edge()
    {_, binding} = register_edges([a, b], a, :required)
    grant(request(a), 60)
    assert_receive {:sipper_registration, ^binding, {:registered, _}}, 500
    reply(request(b), 430, [])

    assert_receive {:sipper_registration, ^binding, {:flow, 2, _, {:down, %Error{status: 430}}}},
                   500

    refute_receive {:sipper_registration, ^binding, {:refresh_failed, _, _}}, 80
  end

  @tag :neg_holds
  test "a crossing bare grant still requires positive proof of removal" do
    a = edge()
    {ua, b} = register_edges([a], a, :required)
    {_, _, req} = p = request(a)
    bare = Message.get(req, "Contact") |> String.split(">") |> hd() |> Kernel.<>(">")
    :ok = Sipper.unregister(b)
    reply(p, 200, [{"Contact", bare}, {"Expires", "60"}])
    reply(request(a), 200, [{"Contact", bare}, {"Expires", "60"}])
    assert_receive {:sipper_registration, ^b, {:ended, {:removal_unconfirmed, _}}}, 500
    assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua)
  end

  for field <- ["From", "To"], outcome <- [:activate, :unsupported, :reject] do
    @tag address_hold: true, field: field, outcome: outcome
    test "wrong #{field} address cannot #{outcome} with the original tag", ctx do
      a = edge()
      registrar = edge()
      {_, b} = register_edges([a], registrar, :preferred)
      {s, src, req} = original = request(a)
      changed = String.replace(Message.get(req, ctx.field), "user@", "other@")
      refute changed == Message.get(req, ctx.field)
      wrong = {s, src, Message.put_first(req, ctx.field, changed)}

      case ctx.outcome do
        :activate -> grant(wrong, 60)
        :unsupported -> grant(wrong, 60, [])
        :reject -> reply(wrong, 439, [])
      end

      refute_receive {:sipper_registration, ^b, _}, 80
      assert {:error, :timeout} = :gen_udp.recv(s, 0, 50)
      grant(original, 120)
      assert_receive {:sipper_registration, ^b, {:registered, %{expires: 120}}}, 500
      assert {:error, :timeout} = :gen_udp.recv(elem(registrar, 0), 0, 50)
    end
  end

  for order <- [:first, :last] do
    @tag address_hold: true, order: order
    test "permanent refusal wins over failed cleanup with unsupported edge #{order}", ctx do
      a = edge()
      b = edge()

      {ua, binding} =
        register_edges(if(ctx.order == :first, do: [a, b], else: [b, a]), a, :required)

      grant(request(a), 60, [])
      removal = request(a)
      reply(request(b), 430, [])
      reply(removal, 500, [])

      assert_receive {:sipper_registration, ^binding, {:ended, {:failed, %Error{status: 430}}}},
                     500

      assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua)
    end
  end

  @tag :address_hold
  test "ambiguous Contact evidence requires cleanup and cannot authorize downgrade" do
    a = edge()
    registrar = edge()
    {ua, b} = register_edges([a], registrar, :preferred)
    {_, _, req} = p = request(a)
    grant(p, 60, [{"Contact", Message.get(req, "Contact")}])
    reply(request(a), 200, [])
    assert_receive {:sipper_registration, ^b, {:ended, {:failed, %Error{kind: :protocol}}}}, 500
    assert {:error, :timeout} = :gen_udp.recv(elem(registrar, 0), 0, 100)
    assert :ok = Sipper.close(ua)
  end

  for shape <- [:rows, :list, :mixed] do
    @tag bare_hold: true, shape: shape
    test "ambiguous ordinary #{shape} cannot authorize fallback", ctx do
      a = edge()
      registrar = edge()
      {ua, b} = register_edges([a], registrar, :preferred)
      {_, _, req} = p = request(a)
      identified = Message.get(req, "Contact")
      bare = hd(String.split(identified, ">")) <> ">"

      entries =
        case ctx.shape do
          :rows -> [bare, bare]
          :list -> [bare <> ", " <> bare]
          :mixed -> [identified, bare, bare]
        end

      reply(p, 200, [{"Expires", "60"} | Enum.map(entries, &{"Contact", &1})])
      reply(request(a), 200, [])
      assert_receive {:sipper_registration, ^b, {:ended, {:failed, %Error{kind: :protocol}}}}, 500
      assert {:error, :timeout} = :gen_udp.recv(elem(registrar, 0), 0, 100)
      assert :ok = Sipper.close(ua)
    end
  end

  @tag :udp_probe
  test "same-socket STUN mapping change retires only that generation and schedules recovery" do
    {s, _} = a = edge()
    b = edge()
    {ua, binding} = register_edges([a, b], a, :required)
    {_, src, first} = p = request(a)
    grant(p, 60, [{"Require", "outbound"}, {"Flow-Timer", "1"}])
    assert_receive {:sipper_registration, ^binding, {:flow, 1, g, :up}}, 500
    grant(request(b), 90)
    assert_receive {:sipper_registration, ^binding, {:flow, 2, other, :up}}, 500

    assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, id::binary-size(12)>> = bytes}} =
             :gen_udp.recv(s, 0, 1500)

    mapped(elem(b, 0), src, id, 10)
    mapped(s, src, <<0::96>>, 10)
    assert {:ok, {@ip, ^src, ^bytes}} = :gen_udp.recv(s, 0, 800)
    mapped(s, src, id, 10)

    assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, next::binary-size(12)>>}} =
             :gen_udp.recv(s, 0, 1600)

    refute id == next
    mapped(s, src, next, 11)

    assert_receive {:sipper_registration, ^binding,
                    {:flow, 1, ^g, {:down, %Error{kind: :flow_failed}}}},
                   500

    refute_receive {:sipper_registration, ^binding, {:lost, _}}, 80
    flow = hd(:sys.get_state(binding.flow).flows)
    assert Process.read_timer(flow.recovery) in 89_000..180_000
    send(binding.flow, {:timeout, flow.recovery, {:recover, 1, g}})
    {_, _, retry} = replacement = request(a)
    assert Message.call_id(first) == Message.call_id(retry)
    assert Message.cseq(retry) == {2, "REGISTER"}
    grant(replacement, 60)
    assert_receive {:sipper_registration, ^binding, {:flow, 1, new, :up}}, 500
    refute new in [g, other]
    send(binding.flow, {:timeout, flow.recovery, {:recover, 1, g}})
    assert {:error, :timeout} = :gen_udp.recv(s, 0, 80)
    assert :ok = Sipper.unregister(binding)
    reply(request(a), 200, [])
    reply(request(b), 200, [])
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua)
  end

  @tag :udp_probe
  test "a matched Binding error loses the last flow once and retains targeted removal" do
    {s, _} = a = edge()
    {_, binding} = register_edges([a], a, :required)
    {_, src, _} = p = request(a)
    grant(p, 60, [{"Require", "outbound"}, {"Flow-Timer", "1"}])
    assert_receive {:sipper_registration, ^binding, {:flow, 1, g, :up}}, 500

    assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, id::binary-size(12)>>}} =
             :gen_udp.recv(s, 0, 1500)

    for _ <- 1..2,
        do: :gen_udp.send(s, @ip, src, <<0x111::16, 0::16, 0x2112A442::32, id::binary>>)

    assert_receive {:sipper_registration, ^binding, {:flow, 1, ^g, {:down, error}}}, 500
    assert_receive {:sipper_registration, ^binding, {:lost, ^error}}, 500
    refute_receive {:sipper_registration, ^binding, {:lost, _}}, 80
    assert :ok = Sipper.unregister(binding)
    {_, _, zero} = removal = request(a)
    assert Message.get(zero, "Expires") == "0"
    reply(removal, 200, [])
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 500
  end

  @spec mapped(:gen_udp.socket(), :inet.port_number(), binary(), integer()) :: :ok
  defp mapped(s, src, id, port) do
    :ok =
      :gen_udp.send(
        s,
        @ip,
        src,
        <<0x101::16, 12::16, 0x2112A442::32, id::binary, 32::16, 8::16, 0, 1,
          Bitwise.bxor(port, 0x2112)::16, 0x5E12A443::32>>
      )
  end

  @tag :udp_probe
  test "renewal cannot move outstanding STUN deadlines and unregister fences retries" do
    {s, _} = a = edge()
    {ua, b} = register_edges([a], a, :required)
    {_, src, _} = p = request(a)
    grant(p, 60, [{"Require", "outbound"}, {"Flow-Timer", "1"}])
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    assert {:ok, {@ip, ^src, <<1::16, _::binary>> = bytes}} = :gen_udp.recv(s, 0, 1500)
    f = hd(:sys.get_state(b.flow).flows)
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    grant(request(a), 120, [{"Require", "outbound"}, {"Flow-Timer", "60"}])
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    assert {:ok, {@ip, ^src, ^bytes}} = :gen_udp.recv(s, 0, 800)
    send(b.flow, {:probe, f.endpoint, 1, make_ref(), :failed})
    refute_receive {:sipper_registration, ^b, {:flow, 1, ^g, {:down, _}}}, 100
    :ok = Sipper.unregister(b)
    reply(request(a), 200, [])
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    assert {:error, :timeout} = :gen_udp.recv(s, 0, 1100)
    assert :ok = Sipper.close(ua)
  end

  @tag :probe_loss
  test "an initial 503 delays recovery without an aggregate loss or downgrade" do
    a = edge()
    {_, b} = register_edges([a], a, :preferred)
    reply(request(a), 503, [{"Retry-After", "99"}])
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, {:down, %Error{status: 503}}}}, 500
    refute_receive {:sipper_registration, ^b, _}, 80
    f = hd(:sys.get_state(b.flow).flows)
    assert Process.read_timer(f.recovery) in 98_000..99_000
    send(b.flow, {:timeout, f.recovery, {:recover, 1, g}})
    grant(request(a), 60)
    assert_receive {:sipper_registration, ^b, {:flow, 1, new, :up}}, 500
    refute new == g
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    assert hd(:sys.get_state(b.flow).flows).failures == 1
  end

  @tag :probe_loss
  test "503 renewal preserves the probe and deadline until expiry" do
    {s, _} = a = edge()
    {_, b} = register_edges([a], a, :required)
    {_, src, _} = req = request(a)
    grant(req, 3, [{"Require", "outbound"}, {"Flow-Timer", "2"}])
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    assert_receive {:sipper_registration, ^b, {:registered, info}}, 500
    f = hd(:sys.get_state(b.flow).flows)
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    reply(request(a), 503, [{"Retry-After", "200"}])
    assert_receive {:sipper_registration, ^b, {:refresh_failed, %Error{status: 503}, ^info}}, 500
    assert %{state: :registered, physical: ^g} = hd(:sys.get_state(b.flow).flows)

    assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, id::binary-size(12)>>}} =
             :gen_udp.recv(s, 0, 2200)

    mapped(s, src, id, 10)
    assert_receive {:sipper_registration, ^b, {:flow, 1, ^g, {:down, _}}}, 1700
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    assert Process.read_timer(hd(:sys.get_state(b.flow).flows).recovery) in 196_000..198_000
  end

  @tag :probe_loss
  test "failed probe fences a crossing renewal before replacement and removal" do
    {s, _} = a = edge()
    {_, b} = register_edges([a], a, :required)
    {_, src, _} = req = request(a)
    grant(req, 60, [{"Require", "outbound"}, {"Flow-Timer", "1"}])
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500

    assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, id::binary-size(12)>>}} =
             :gen_udp.recv(s, 0, 1500)

    f = hd(:sys.get_state(b.flow).flows)
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    renewal = request(a)
    :ok = :gen_udp.send(s, @ip, src, <<0x111::16, 0::16, 0x2112A442::32, id::binary>>)
    assert_receive {:sipper_registration, ^b, {:flow, 1, ^g, {:down, _}}}, 500
    grant(renewal, 60)
    refute_receive {:sipper_registration, ^b, {:refreshed, _}}, 100
    :ok = Sipper.unregister(b)
    {_, _, zero} = removal = request(a)
    assert Message.cseq(zero) == {3, "REGISTER"}
    assert Message.get(zero, "Expires") == "0"
    reply(removal, 200, [])
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
  end

  @tag :probe_loss
  test "the seventh identical retransmission ends with a final eight second wait" do
    {s, _} = a = edge()
    {_, b} = register_edges([a], a, :required)
    {_, src, _} = req = request(a)
    grant(req, 120)
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    ep = hd(:sys.get_state(b.flow).flows).endpoint

    bytes =
      Enum.map(0..7, fn n ->
        probe = :sys.get_state(ep).routing.probes[g]

        send(
          ep,
          {:timeout, if(n == 0, do: probe.timer, else: sole_request(probe).timer), {:stun, g}}
        )

        assert {:ok, {@ip, ^src, <<1::16, _::binary>> = data}} = :gen_udp.recv(s, 0, 300)
        next = :sys.get_state(ep).routing.probes[g]

        assert Process.read_timer(sole_request(next).timer) in (Sipper.Stun.delay(n) - 250)..Sipper.Stun.delay(
                 n
               )

        data
      end)

    assert length(Enum.uniq(bytes)) == 1
    send(ep, {:timeout, sole_request(:sys.get_state(ep).routing.probes[g]).timer, {:stun, g}})
    assert_receive {:sipper_registration, ^b, {:lost, %Error{kind: :flow_failed}}}, 500
  end

  for failure <- [:missing, 430] do
    @tag probe_expiry: true, failure: failure
    test "renewal #{failure} cannot tear down the healthy sibling", ctx do
      a = edge()
      other = edge()
      {ua, b} = register_edges([a, other], a, :required)
      grant(request(a), 60)
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      grant(request(other), 90)
      assert_receive {:sipper_registration, ^b, {:flow, 2, _, :up}}, 500
      f = hd(:sys.get_state(b.flow).flows)
      send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})

      if ctx.failure == :missing do
        reply(request(a), 200, [{"Require", "outbound"}])
      else
        reply(request(a), 430, [])
      end

      assert_receive {:sipper_registration, ^b, {:flow, 1, ^g, {:down, _}}}, 500
      refute_receive {:sipper_registration, ^b, {:lost, _}}, 80
      :ok = Sipper.unregister(b)
      if ctx.failure == 430, do: reply(request(a), 200, [])
      reply(request(other), 200, [])
      assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
      assert :ok = Sipper.close(ua)
    end
  end

  @tag :probe_expiry
  test "an overdue final STUN response cannot restore a stalled endpoint" do
    {s, _} = a = edge()
    {_, b} = register_edges([a], a, :required)
    {_, src, _} = req = request(a)
    grant(req, 120)
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    ep = hd(:sys.get_state(b.flow).flows).endpoint
    send(ep, {:timeout, :sys.get_state(ep).routing.probes[g].timer, {:stun, g}})

    assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, id::binary-size(12)>>}} =
             :gen_udp.recv(s, 0, 500)

    :sys.replace_state(ep, fn state ->
      update_in(state.routing.probes[g].requests[id].start, &(&1 - 72_000))
    end)

    mapped(s, src, id, 42)
    assert_receive {:sipper_registration, ^b, {:lost, %Error{kind: :flow_failed}}}, 500
  end

  @spec failed_edge(atom()) :: {edge(), pid(), Sipper.Binding.t(), map(), integer()}
  defp failed_edge(mode) do
    a = edge()
    {ua, b} = register_edges([a], a, mode)
    {_, src, _} = p = request(a)
    grant(p, 120)
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    f = hd(:sys.get_state(b.flow).flows)
    f = Map.put(f, :old_socket, :sys.get_state(f.endpoint).socket)
    send(b.flow, {:probe, f.endpoint, 1, g, :failed})
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    timer = hd(:sys.get_state(b.flow).flows).recovery
    send(b.flow, {:timeout, timer, {:recover, 1, g}})
    {a, ua, b, f, src}
  end

  @tag :udp_holds
  test "replacement changes the UDP association and ignores stale socket errors" do
    {a, _, b, f, old} = failed_edge(:required)
    {_, src, req} = p = request(a)
    refute src == old
    assert Message.get(req, "Contact") =~ ":#{src}"
    grant(p, 120)
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    refute f.physical == g
    send(f.endpoint, {:timeout, :sys.get_state(f.endpoint).routing.probes[g].timer, {:stun, g}})
    assert {:ok, {_, ^src, <<1::16, _::binary>>}} = :gen_udp.recv(elem(a, 0), 0, 300)
    send(f.endpoint, {:udp_error, f.old_socket, :econnrefused})
    refute_receive {:sipper_registration, ^b, {:lost, _}}, 80
  end

  for status <- [430, 439] do
    @tag udp_holds: true, status: status
    test "recovery #{status} settles a possible grant first", ctx do
      {a, ua, b, _, _} = failed_edge(:preferred)
      reply(request(a), ctx.status, [])
      {_, _, req} = removal = request(a)
      assert Message.get(req, "Expires") == "0"
      assert Message.cseq(req) == {3, "REGISTER"}
      reply(removal, 200, [])

      if ctx.status == 430 do
        assert_receive {:sipper_registration, ^b, {:ended, {:failed, %Error{status: 430}}}}, 500
      else
        {_, _, r} = ordinary = request(a)
        refute Message.get(r, "Contact") =~ "reg-id"
        grant(ordinary, 60, [])
        assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
        :ok = Sipper.unregister(b)
        reply(request(a), 200, [])
        assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
      end

      assert :ok = Sipper.close(ua)
    end
  end

  for response <- [:grant, :retry] do
    @tag udp_holds: true, response: response
    test "expiry retains queued renewal evidence for #{response}", ctx do
      a = edge()
      {_, b} = register_edges([a], a, :required)
      {_, old_port, _} = initial = request(a)
      grant(initial, 60)
      assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
      f = hd(:sys.get_state(b.flow).flows)
      :sys.suspend(f.endpoint)

      try do
        send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
        assert map_size(:sys.get_state(b.flow).pending) == 1

        :sys.replace_state(b.flow, fn state ->
          %{
            state
            | flows: [%{hd(state.flows) | expires_at: System.monotonic_time(:millisecond) - 1}]
          }
        end)

        :sys.suspend(b.flow)
      after
        :sys.resume(f.endpoint)
      end

      try do
        r = request(a)
        if ctx.response == :grant, do: grant(r, 60), else: reply(r, 503, [{"Retry-After", "250"}])
        Process.sleep(40)
      after
        :sys.resume(b.flow)
      end

      assert_receive {:sipper_registration, ^b, {:lost, _}}, 500

      if ctx.response == :retry do
        assert Process.read_timer(hd(:sys.get_state(b.flow).flows).recovery) in 249_000..250_000
      end

      :ok = Sipper.unregister(b)
      {_, new_port, zero} = removal = request(a)
      refute new_port == old_port
      assert Message.cseq(zero) == {3, "REGISTER"}
      reply(removal, 200, [])
      assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    end
  end

  for delay <- ["100", "999999999999999999"] do
    @tag udp_holds: true, delay: delay
    test "503 uses earliest live snapshot and preserves a #{delay} second floor", ctx do
      a = edge()
      c = edge()
      {_, b} = register_edges([a, c], a, :required)
      grant(request(a), 60)
      assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
      grant(request(c), 120)
      assert_receive {:sipper_registration, ^b, {:refreshed, info}}, 500
      f = List.last(:sys.get_state(b.flow).flows)
      send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 2, f.generation}})
      reply(request(c), 503, [{"Retry-After", ctx.delay}])
      assert_receive {:sipper_registration, ^b, {:refresh_failed, _, ^info}}, 500
      assert Process.alive?(b.flow)
      assert Process.read_timer(List.last(:sys.get_state(b.flow).flows).recovery) >= 99_000
    end
  end

  for status <- [200, 439] do
    @tag udp_holds: true, status: status
    test "renewal #{status} without Outbound loses final flow before cleanup", ctx do
      a = edge()
      {_, b} = register_edges([a], a, :required)
      grant(request(a), 60)
      assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
      f = hd(:sys.get_state(b.flow).flows)
      send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
      if ctx.status == 200, do: grant(request(a), 60, []), else: reply(request(a), 439, [])
      assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
      reply(request(a), 200, [])

      assert_receive {:sipper_registration, ^b,
                      {:ended, {:failed, %Error{kind: :outbound_required}}}},
                     500
    end
  end

  @tag :udp_holds
  test "unanswered STUN retains the next negotiated ping independently" do
    {s, _} = a = edge()
    {_, b} = register_edges([a], a, :required)
    grant(request(a), 120, [{"Require", "outbound"}, {"Flow-Timer", "1"}])
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    assert {:ok, {_, _, first}} = :gen_udp.recv(s, 0, 1400)
    assert {:ok, {_, _, ^first}} = :gen_udp.recv(s, 0, 700)
    assert {:ok, {_, _, next}} = :gen_udp.recv(s, 0, 700)
    refute next == first
  end

  @tag :udp_holds
  test "a delayed retransmission respects the original absolute cutoff" do
    {s, _} = a = edge()
    {_, b} = register_edges([a], a, :required)
    grant(request(a), 120)
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    ep = hd(:sys.get_state(b.flow).flows).endpoint
    send(ep, {:timeout, :sys.get_state(ep).routing.probes[g].timer, {:stun, g}})
    assert {:ok, {_, _, bytes}} = :gen_udp.recv(s, 0, 500)

    state =
      :sys.replace_state(ep, fn state ->
        update_in(state.routing.probes[g].requests, fn requests ->
          Map.new(requests, fn {id, r} -> {id, %{r | start: r.start - 71_100}} end)
        end)
      end)

    send(ep, {:timeout, sole_request(state.routing.probes[g]).timer, {:stun, g}})
    assert {:ok, {_, _, ^bytes}} = :gen_udp.recv(s, 0, 300)
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 700
  end

  @spec sole_request(map()) :: map()
  defp sole_request(probe) do
    [request] = Map.values(probe.requests)
    request
  end

  for reason <- [:remove, :replacement, :rejection] do
    @tag udp_again: true, reason: reason
    test "a successful probe resets backoff independently of #{reason}", ctx do
      a = edge()
      {_, b} = register_edges([a], a, :required)
      {_, src, _} = p = request(a)
      grant(p, 120)
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      f = hd(:sys.get_state(b.flow).flows)
      send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
      reply(request(a), 503, [])
      assert_receive {:sipper_registration, ^b, {:refresh_failed, _, _}}, 500
      send(b.flow, {:probe, f.endpoint, 1, g, :ok})
      send(b.flow, {:probe, f.endpoint, 1, g, :failed})
      assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
      current = hd(:sys.get_state(b.flow).flows)

      if ctx.reason == :remove do
        :ok = Sipper.unregister(b)
        {_, other, zero} = removal = request(a)
        refute other == src
        assert Message.get(zero, "Expires") == "0"
        reply(removal, 200, [])
        assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
      else
        send(b.flow, {:timeout, current.recovery, {:recover, 1, g}})
        {_, other, _} = retry = request(a)
        if ctx.reason == :replacement, do: refute(other == src)
        reply(retry, 430, [])
        {_, _, zero} = removal = request(a)
        assert Message.get(zero, "Expires") == "0"
        reply(removal, 200, [])
        assert_receive {:sipper_registration, ^b, {:ended, {:failed, %Error{status: 430}}}}, 500
      end
    end
  end

  @tag :udp_again
  test "last renewal 430 retains the previous grant for cleanup" do
    a = edge()
    {_, b} = register_edges([a], a, :required)
    grant(request(a), 60)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    f = hd(:sys.get_state(b.flow).flows)
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    reply(request(a), 430, [])
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    {_, _, zero} = removal = request(a)
    assert Message.get(zero, "Expires") == "0"
    reply(removal, 200, [])
    assert_receive {:sipper_registration, ^b, {:ended, {:failed, %Error{status: 430}}}}, 500
  end

  @tag :udp_again
  test "cleanup after Timer F and recovery 439 checks the original bare Contact" do
    a = edge()
    {ua, b} = register_edges([a], a, :preferred)
    {_, _, req} = request(a)
    original = hd(String.split(Message.get(req, "Contact"), ">")) <> ">"
    f = hd(:sys.get_state(b.flow).flows)
    send(f.endpoint, {:timer, {Message.top_via_branch(req), "REGISTER"}, :f})
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, {:down, _}}}, 500
    send(b.flow, {:timeout, hd(:sys.get_state(b.flow).flows).recovery, {:recover, 1, g}})
    reply(request(a), 439, [])
    reply(request(a), 200, [{"Contact", original}, {"Expires", "60"}])
    {_, _, target} = exact = request(a)
    assert Message.get(target, "Contact") == original
    assert Message.get(target, "Expires") == "0"
    assert Message.cseq(target) == {4, "REGISTER"}
    reply(exact, 200, [{"Contact", original}, {"Expires", "60"}])
    assert_receive {:sipper_registration, ^b, {:ended, {:removal_unconfirmed, _}}}, 500
    assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua)
  end

  for status <- [:ambiguous, :missing, 200, 403, 430, 439, 503] do
    @tag udp_again: true, status: status
    test "withdrawal waits for committed #{status} before permitting retry", ctx do
      a = edge()
      {_, b} = register_edges([a], a, :required)
      grant(request(a), 60)
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      f = hd(:sys.get_state(b.flow).flows)
      send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
      r = request(a)
      :sys.suspend(f.endpoint)

      try do
        case ctx.status do
          :ambiguous -> grant(r, 60, [{"Contact", Message.get(elem(r, 2), "Contact")}])
          :missing -> reply(r, 200, [])
          200 -> grant(r, 60, [])
          status -> reply(r, status, [{"Retry-After", "250"}])
        end

        await_queued_reply(f.endpoint)
        send(b.flow, {:probe, f.endpoint, 1, g, :failed})
        assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
        send(b.flow, {:timeout, hd(:sys.get_state(b.flow).flows).recovery, {:recover, 1, g}})
        :sys.get_state(b.flow)
      after
        :sys.resume(f.endpoint)
      end

      if ctx.status == 503 do
        assert {:error, :timeout} = :gen_udp.recv(elem(a, 0), 0, 100)
        assert Process.read_timer(hd(:sys.get_state(b.flow).flows).recovery) in 249_000..250_000
      else
        {_, _, zero} = removal = request(a)
        assert Message.get(zero, "Expires") == "0"
        reply(removal, 200, [])
        assert_receive {:sipper_registration, ^b, {:ended, {:failed, error}}}, 500

        case ctx.status do
          :ambiguous -> assert error.kind == :protocol
          :missing -> assert error.kind == :binding_missing
          status -> assert error.status == status
        end
      end
    end
  end

  @spec edge_account(edge(), edge(), edge()) :: keyword()
  defp edge_account({_, a}, {_, b}, {_, registrar}) do
    var = "SIPPER_TEST_EDGE_#{System.unique_integer([:positive])}"
    System.put_env(var, "fixture")
    on_exit(fn -> System.delete_env(var) end)

    credentials =
      for {scope, service, user} <- [
            {:proxy, a, "east"},
            {:proxy, b, "west"},
            {:origin, registrar, "user"}
          ] do
        Sipper.Credential.new!(
          scope: scope,
          service: service,
          username: user,
          realm: "lab",
          source: {:env, var}
        )
      end

    policy = [instance: @instance, flows: [{1, a}, {2, b}], mode: :preferred]
    [aor: "sip:user@127.0.0.1", registrar: registrar, outbound: policy, credentials: credentials]
  end

  @spec edge_challenge(request(), 401 | 407) :: :ok
  defp edge_challenge(req, status) do
    field = if status == 401, do: "WWW-Authenticate", else: "Proxy-Authenticate"

    reply(req, status, [
      {field, ~s(Digest realm="lab", nonce="edge-fixture", algorithm=SHA-256, qop="auth")}
    ])
  end

  @tag :edge_auth
  test "same realm selects the configured edge per REGISTER and registrar for origin" do
    a = edge()
    b = edge()
    registrar = edge()
    {:ok, ua} = Sipper.start_link(account: edge_account(a, b, registrar))
    {:ok, h} = Sipper.register(ua)

    for {peer, user} <- [{a, "east"}, {b, "west"}] do
      edge_challenge(request(peer), 407)
      {_, _, proxy} = signed = request(peer)
      assert proxy.request_uri == elem(registrar, 1)
      assert Message.get(proxy, "Proxy-Authorization") =~ ~s(username="#{user}")
      refute Message.get(proxy, "Authorization")
      edge_challenge(signed, 401)
      {_, _, both} = accepted = request(peer)
      assert Message.get(both, "Authorization") =~ ~s(username="user")
      assert Message.get(both, "Proxy-Authorization") =~ ~s(username="#{user}")
      grant(accepted, 60)
      assert_receive {:sipper_registration, ^h, {:flow, _, _, :up}}, 500
    end

    :ok = Sipper.unregister(h)

    for {peer, user} <- [{b, "west"}, {a, "east"}] do
      edge_challenge(request(peer), 407)
      {_, _, zero} = removal = request(peer)
      assert Message.get(zero, "Proxy-Authorization") =~ ~s(username="#{user}")
      assert Message.get(zero, "Expires") == "0"
      reply(removal, 200, [])
    end

    assert_receive {:sipper_registration, ^h, {:ended, :removed}}, 500
    assert :ok = Sipper.close(ua)
  end

  @tag :edge_auth
  test "ordinary fallback cannot borrow edge authority" do
    a = edge()
    b = edge()
    registrar = edge()
    {:ok, ua} = Sipper.start_link(account: edge_account(a, b, registrar))
    {:ok, h} = Sipper.register(ua)
    for peer <- [a, b], do: reply(request(peer), 439, [])
    edge_challenge(request(registrar), 407)
    assert_receive {:sipper_registration, ^h, {:ended, {:failed, %Error{kind: :auth_scope}}}}, 500
    assert {:error, :timeout} = :gen_udp.recv(elem(registrar, 0), 0, 100)
  end

  for mode <- [:none, :empty, :other] do
    @tag edge_auth: true, mode: mode
    test "an edge cannot use a sibling credential with #{mode} policy", ctx do
      a = edge()
      b = edge()
      config = edge_account(a, b, edge())

      {opts, credentials, kind} =
        case ctx.mode do
          :none -> {[auth: :none], config[:credentials], :auth_required}
          :empty -> {[], [], :auth_required}
          :other -> {[], tl(config[:credentials]), :auth_scope}
        end

      {:ok, ua} = Sipper.start_link(account: Keyword.put(config, :credentials, credentials))
      {:ok, h} = Sipper.register(ua, opts)
      edge_challenge(request(a), 407)

      assert_receive {:sipper_registration, ^h,
                      {:flow, 1, _, {:down, %Error{kind: ^kind, status: 407}}}},
                     500

      grant(request(b), 60)
      assert_receive {:sipper_registration, ^h, {:flow, 2, _, :up}}, 500
      assert {:error, :timeout} = :gen_udp.recv(elem(a, 0), 0, 100)
    end
  end

  for outcome <- [:absent, :zero, :duplicate, :minimum, :nonincreasing, :no_min, :spent] do
    @tag crossing: true, outcome: outcome
    test "crossing renewal retains #{outcome} evidence", ctx do
      a = edge()
      {_, b} = register_edges([a], a, :required)
      grant(request(a), 60)
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      f = hd(:sys.get_state(b.flow).flows)
      send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})

      if ctx.outcome == :spent do
        for minimum <- ["80", "100"], do: reply(request(a), 423, [{"Min-Expires", minimum}])
      end

      {_, old_port, req} = r = request(a)
      :sys.suspend(f.endpoint)

      try do
        case ctx.outcome do
          :absent ->
            reply(r, 200, [{"Require", "outbound"}])

          :zero ->
            grant(r, 0)

          :duplicate ->
            grant(r, 60, [{"Require", "outbound"}, {"Contact", Message.get(req, "Contact")}])

          :nonincreasing ->
            reply(r, 423, [{"Min-Expires", "60"}])

          :no_min ->
            reply(r, 423, [])

          _ ->
            reply(r, 423, [{"Min-Expires", "150"}])
        end

        await_queued_reply(f.endpoint)
        send(b.flow, {:probe, f.endpoint, 1, g, :failed})
        assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
        send(b.flow, {:timeout, hd(:sys.get_state(b.flow).flows).recovery, {:recover, 1, g}})
        :sys.get_state(b.flow)
      after
        :sys.resume(f.endpoint)
      end

      {_, new_port, next} = p = request(a)

      if ctx.outcome == :minimum do
        assert Message.get(next, "Expires") == "150"
        refute new_port == old_port
        refute Message.get(next, "Contact") == Message.get(req, "Contact")
        reply(p, 423, [{"Min-Expires", "180"}])
        {_, ^new_port, second} = q = request(a)
        assert Message.get(second, "Contact") == Message.get(next, "Contact")
        assert Message.get(second, "Expires") == "180"
        reply(q, 423, [{"Min-Expires", "200"}])
        {_, _, zero} = cleanup = request(a)
        assert Message.get(zero, "Expires") == "0"
        reply(cleanup, 200, [])
      else
        assert Message.get(next, "Expires") == "0"
        reply(p, 200, [])
      end

      assert_receive {:sipper_registration, ^b, {:ended, {:failed, error}}}, 500

      expected =
        case ctx.outcome do
          kind when kind in [:absent, :zero] -> :binding_missing
          :duplicate -> :protocol
          _ -> :invalid_expiry
        end

      assert error.kind == expected
    end
  end

  @spec resolving_account([binary()], Sipper.Discovery.resolver()) :: pid()
  defp resolving_account(services, resolver) do
    flows = for {uri, id} <- Enum.with_index(services, 1), do: {id, uri}
    policy = [instance: @instance, flows: flows, mode: :required]

    config = [
      aor: "sip:600@127.0.0.1",
      registrar: "sip:127.0.0.1",
      transport: :udp,
      routing: :rfc3263,
      outbound: policy
    ]

    {:ok, ua} = Sipper.Account.start_link([account: config], resolver)
    ua
  end

  @spec edge_resolver(pid()) :: Sipper.Discovery.resolver()
  defp edge_resolver(owner) do
    fn
      "_sip._udp.edge.example.test", :srv ->
        send(owner, {:srv, self()})

        receive do
          {:answer, port} ->
            {:ok,
             [
               %{
                 type: :srv,
                 priority: 1,
                 weight: 1,
                 target: "host.example.test",
                 port: port,
                 ttl: 0
               }
             ]}

          :fail ->
            {:error, :temporary}
        after
          1600 -> {:error, :temporary}
        end

      "host.example.test", :a ->
        {:ok, [%{type: :a, address: @ip, ttl: 0}]}

      _, _ ->
        {:error, :nodata}
    end
  end

  @tag :edge_dns
  test "a replacement re-resolves the configured service while live renewal and removal stay pinned" do
    a = edge()
    c = edge()
    ua = resolving_account(["sip:edge.example.test;transport=udp"], edge_resolver(self()))
    assert {:ok, b} = Sipper.register(ua)
    assert_receive {:srv, pid}, 500
    {:ok, port} = :inet.port(elem(a, 0))
    send(pid, {:answer, port})
    {_, src, req} = initial = request(a)
    grant(initial, 60)
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    [f] = :sys.get_state(b.flow).flows
    send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
    {_, ^src, _} = renewal = request(a)
    grant(renewal, 60)
    assert_receive {:sipper_registration, ^b, {:refreshed, _}}, 500
    send(b.flow, {:probe, f.endpoint, 1, g, :failed})
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    send(b.flow, {:timeout, hd(:sys.get_state(b.flow).flows).recovery, {:recover, 1, g}})
    assert_receive {:srv, next}, 500
    {:ok, other} = :inet.port(elem(c, 0))
    send(next, {:answer, other})
    {_, rotated, replacement} = p = request(c)
    refute rotated == src
    assert Message.get(replacement, "Call-ID") == Message.get(req, "Call-ID")
    assert Message.cseq(replacement) == {3, "REGISTER"}
    grant(p, 60)
    assert_receive {:sipper_registration, ^b, {:flow, 1, _, :up}}, 500
    :ok = Sipper.unregister(b)
    {_, ^rotated, zero} = removal = request(c)
    assert Message.get(zero, "Expires") == "0"
    reply(removal, 200, [])
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    refute_receive {:srv, _}, 60
  end

  @tag :edge_dns
  test "a stalled lookup permits a sibling grant and cannot publish after removal" do
    {_, service} = a = edge()

    ua =
      resolving_account(["sip:edge.example.test;transport=udp", service], edge_resolver(self()))

    assert {:ok, b} = Sipper.register(ua)
    assert_receive {:srv, pid}, 500
    grant(request(a), 60)
    assert_receive {:sipper_registration, ^b, {:flow, 2, _, :up}}, 500
    :ok = Sipper.unregister(b)
    {_, _, zero} = removal = request(a)
    assert Message.get(zero, "Expires") == "0"
    reply(removal, 200, [])
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
    {:ok, port} = :inet.port(elem(a, 0))
    send(pid, {:answer, port})
    assert {:error, :timeout} = :gen_udp.recv(elem(a, 0), 0, 100)
  end

  @tag :edge_dns
  test "a resolver exit cannot strand an admitted edge" do
    ua =
      resolving_account(["sip:edge.example.test;transport=udp"], fn _, _ ->
        exit(:resolver_failed)
      end)

    assert {:ok, b} = Sipper.register(ua)

    assert_receive {:sipper_registration, ^b,
                    {:flow, 1, _, {:down, %Error{kind: :dns_unavailable}}}},
                   900

    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :cancelled}}, 500
  end

  @tag :edge_dns
  test "removal after loss resolves the same service and preserves the previous Contact" do
    a = edge()
    c = edge()
    ua = resolving_account(["sip:edge.example.test;transport=udp"], edge_resolver(self()))
    assert {:ok, b} = Sipper.register(ua)
    assert_receive {:srv, pid}, 500
    {:ok, port} = :inet.port(elem(a, 0))
    send(pid, {:answer, port})
    {_, src, req} = initial = request(a)
    grant(initial, 60)
    assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
    [f] = :sys.get_state(b.flow).flows
    send(b.flow, {:probe, f.endpoint, 1, g, :failed})
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    :ok = Sipper.unregister(b)
    assert_receive {:srv, next}, 500
    {:ok, other} = :inet.port(elem(c, 0))
    send(next, {:answer, other})
    {_, rotated, zero} = removal = request(c)
    refute rotated == src
    assert Message.get(zero, "Contact") == Message.get(req, "Contact")
    assert Message.get(zero, "Expires") == "0"
    reply(removal, 200, [])
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
  end

  for scenario <- [:cancelled, :minimum] do
    @tag dns_hold: true, scenario: scenario
    test "resolved replacement with #{scenario} crossing", ctx do
      a = edge()
      ua = resolving_account(["sip:edge.example.test;transport=udp"], edge_resolver(self()))
      {:ok, b} = Sipper.register(ua)
      assert_receive {:srv, pid}, 500
      {:ok, port} = :inet.port(elem(a, 0))
      send(pid, {:answer, port})
      {_, src, _} = initial = request(a)
      grant(initial, 60)
      assert_receive {:sipper_registration, ^b, {:flow, 1, g, :up}}, 500
      [f] = :sys.get_state(b.flow).flows

      if ctx.scenario == :minimum do
        send(b.flow, {:timeout, f.renew_timer, {:lease, :renew, 1, f.generation}})
        r = request(a)
        :sys.suspend(f.endpoint)
        reply(r, 423, [{"Min-Expires", "150"}])
        await_queued_reply(f.endpoint)
      end

      send(b.flow, {:probe, f.endpoint, 1, g, :failed})
      assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
      send(b.flow, {:timeout, hd(:sys.get_state(b.flow).flows).recovery, {:recover, 1, g}})
      if ctx.scenario == :minimum, do: :sys.resume(f.endpoint)
      assert_receive {:srv, next}, 500

      if ctx.scenario == :minimum do
        send(next, :fail)
        assert_receive {:sipper_registration, ^b, {:flow, 1, ng, {:down, _}}} when ng != g, 900
        send(b.flow, {:timeout, hd(:sys.get_state(b.flow).flows).recovery, {:recover, 1, ng}})
        assert_receive {:srv, last}, 500
        send(last, {:answer, port})
        {_, _, retry} = request(a)
        assert Message.get(retry, "Expires") == "150"
      else
        :sys.suspend(f.endpoint)

        try do
          send(next, {:answer, port})

          await_condition(fn ->
            [pending] = Map.values(:sys.get_state(b.flow).pending)
            is_nil(pending[:lookup])
          end)

          :ok = Sipper.unregister(b)
          assert_receive {:sipper_registration, ^b, {:ending, :remove}}, 500
          :sys.get_state(b.flow)
        after
          :sys.resume(f.endpoint)
        end

        receive do
          {:srv, again} -> send(again, {:answer, port})
        after
          120 -> :ok
        end

        {_, rotated, zero} = removal = request(a)
        assert Message.get(zero, "Expires") == "0"
        refute rotated == src
        reply(removal, 200, [])
        assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 500
      end
    end
  end

  @spec await_queued_reply(pid()) :: :ok
  defp await_queued_reply(endpoint) do
    await_condition(fn ->
      {:messages, messages} = Process.info(endpoint, :messages)
      Enum.any?(messages, &match?({:udp, _, _, _, _}, &1))
    end)
  end

  @spec await_condition((-> boolean()), non_neg_integer()) :: :ok
  defp await_condition(check, attempts \\ 100)
  defp await_condition(_, 0), do: flunk("crossing did not reach the expected state")

  defp await_condition(check, attempts) do
    if check.() do
      :ok
    else
      Process.sleep(2)
      await_condition(check, attempts - 1)
    end
  end

  @tag :physical_loss
  test "a failed mapping fences new requests before the binding consumes the loss" do
    {s, uri} = a = edge()
    {ua, b} = register_edges([a], a, :required)
    {_, src, _} = p = request(a)

    grant(p, 60, [
      {"Require", "outbound"},
      {"Flow-Timer", "1"},
      {"Service-Route", "<sip:old.example.test;lr>"}
    ])

    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    [f] = :sys.get_state(b.flow).flows
    :sys.suspend(b.flow)

    try do
      for port <- [10, 11] do
        assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, id::binary-size(12)>>}} =
                 :gen_udp.recv(s, 0, 1500)

        mapped(s, src, id, port)
      end

      await_condition(fn -> :sys.get_state(f.endpoint).routing.probes == %{} end)
      assert {:ok, _} = Sipper.options(ua, uri)
      assert {:ok, {@ip, fresh, raw}} = :gen_udp.recv(s, 0, 700)
      refute fresh == src
      refute Message.get(Message.parse!(raw), "Route")
    after
      :sys.resume(b.flow)
    end
  end

  @tag :queued_close
  test "failed OPTIONS retransmission reports transport before its outer deadline" do
    {s, uri} = a = edge()
    {ua, b} = register_edges([a], a, :required)
    {_, src, _} = p = request(a)
    grant(p, 60, [{"Require", "outbound"}, {"Flow-Timer", "1"}])
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    [f] = :sys.get_state(b.flow).flows

    assert {:ok, {@ip, ^src, <<1::16, 0::16, 0x2112A442::32, _::binary-size(12)>>}} =
             :gen_udp.recv(s, 0, 1500)

    assert {:ok, probe} = Sipper.options(ua, uri)
    assert {:ok, {@ip, ^src, <<"OPTIONS ", _::binary>>}} = :gen_udp.recv(s, 0, 500)
    send(f.endpoint, {:udp_error, :sys.get_state(f.endpoint).socket, :econnrefused})
    assert_receive {:sipper_registration, ^b, {:lost, _}}, 500
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :transport}}}, 1400
  end
end
