defmodule Sipper.Protocol.DNSServerTest do
  @moduledoc """
  Independent OTP resolver checks for the authoritative DNS fixture.

  RFC 4592 section 2.2.2 and RFC 2308 section 2.2: an empty nonterminal exists
  when a longer owner name exists below it. OTP must see NOERROR with an empty
  answer for that ancestor, while a genuinely absent name is NXDOMAIN.
  """

  use ExUnit.Case, async: true

  alias Sipper.Test.DNS

  @type dns_result :: {:dns_rec, tuple(), [tuple()], [tuple()], [tuple()], [tuple()]}

  test "an empty nonterminal answers NOERROR and its SRV child resolves" do
    zone = %{
      {"_sip._udp.voice.example.test", :srv} => [
        {:srv, 0, 1, 5060, "edge.example.test"}
      ]
    }

    server = start_supervised!({DNS, zone})
    options = resolver_options(server)

    assert {:ok, naptr} =
             :inet_res.resolve(~c"voice.example.test", :in, :naptr, options)

    assert noerror_empty?(naptr)

    assert {:ok, srv} =
             :inet_res.resolve(~c"_sip._udp.voice.example.test", :in, :srv, options)

    assert srv_records(srv) == [{0, 1, 5060, ~c"edge.example.test"}]

    assert {:error, :nxdomain} =
             :inet_res.resolve(~c"absent.example.test", :in, :naptr, options)
  end

  @spec resolver_options(pid()) :: keyword()
  defp resolver_options(server) do
    {ip, port} = DNS.address(server)
    [nameservers: [{ip, port}], timeout: 500]
  end

  @spec noerror_empty?(dns_result()) :: boolean()
  defp noerror_empty?({:dns_rec, header, _questions, answers, _authority, _additional}) do
    response_code(header) == 0 and answers == []
  end

  @spec response_code(tuple()) :: non_neg_integer()
  defp response_code(header), do: elem(header, tuple_size(header) - 1)

  @spec srv_records(dns_result()) :: [
          {non_neg_integer(), non_neg_integer(), integer(), charlist()}
        ]
  defp srv_records({:dns_rec, _header, _questions, answers, _authority, _additional}) do
    Enum.flat_map(answers, fn
      {:dns_rr, _domain, :srv, _class, _cnt, _ttl, data, _tm, _bm, _func} -> [data]
      _other -> []
    end)
  end
end
