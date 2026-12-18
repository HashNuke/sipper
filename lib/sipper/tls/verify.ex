defmodule Sipper.TLS.Verify do
  @moduledoc false
  # `:ssl` verify_fun that enforces the SIP service identity on the peer
  # certificate after chain validation. The built-in hostname match is disabled
  # by the caller so RFC 5922 URI identities and the no-wildcard rule apply.

  alias Sipper.TLS.Identity

  @type result :: {:valid, binary()} | {:fail, term()} | {:unknown, binary()}

  @spec verify_fun(binary() | tuple() | :undefined, term(), binary()) :: result()
  def verify_fun(cert, event, reference) do
    case event(event, reference) do
      :authorize -> authorize(cert, reference)
      result -> result
    end
  end

  # RFC 5280 §4.2. OTP handles criticality for unrecognized extensions.
  @doc false
  @spec event(term(), binary()) :: :authorize | result()
  def event({:bad_cert, :hostname_check_failed}, _reference), do: {:fail, :tls_identity}
  def event({:bad_cert, reason}, _reference), do: {:fail, reason}
  def event(:valid, reference), do: {:valid, reference}
  def event(:valid_peer, _reference), do: :authorize
  def event(_, reference), do: {:unknown, reference}

  @spec authorize(binary() | tuple() | :undefined, binary()) :: result()
  defp authorize(cert, reference) when is_tuple(cert) or is_binary(cert) do
    case Identity.authorize(cert, reference) do
      :ok -> {:valid, reference}
      {:error, :tls_identity} -> {:fail, :tls_identity}
    end
  end

  defp authorize(:undefined, _reference), do: {:fail, :tls_identity}

  @spec code_change(term(), binary(), term()) :: {:ok, binary()}
  def code_change(_old_vsn, reference, _extra), do: {:ok, reference}
end
