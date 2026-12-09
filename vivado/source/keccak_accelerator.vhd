----------------------------------------------------------------------------------
-- Company: 
-- Engineer: 
-- 
-- Create Date: 12/09/2026 05:37:45 PM
-- Design Name: 
-- Module Name: keccak_accelerator - Behavioral
-- Project Name: 
-- Target Devices: 
-- Tool Versions: 
-- Description: 
-- 
-- Dependencies: 
-- 
-- Revision:
-- Revision 0.01 - File Created
-- Additional Comments:
-- 
----------------------------------------------------------------------------------
library IEEE;
use IEEE.STD_LOGIC_1164.ALL;
use IEEE.NUMERIC_STD.ALL;

entity keccak_accelerator is
    Port (
        clk          : in  std_logic;
        rst          : in  std_logic;
        -- Interfaz de entrada (1600 bits)
        input_ready  : out std_logic;
        input_valid  : in  std_logic;
        input        : in  std_logic_vector(25*64 - 1 downto 0);
        -- Interfaz de salida (1600 bits)
        output_ready : in  std_logic;
        output_valid : out std_logic;
        output       : out std_logic_vector(25*64 - 1 downto 0)
    );
end keccak_accelerator;

architecture Behavioral of keccak_accelerator is

    type state_array_t is array (0 to 24) of std_logic_vector(63 downto 0);
    type col_array_t   is array (0 to 4)  of std_logic_vector(63 downto 0);
    type int25_array   is array (0 to 24) of integer range 0 to 63;
    type rc_array_t    is array (0 to 23) of std_logic_vector(63 downto 0);

    -- Desplazamientos Rho indexados directamente por posición i = 0..24
    constant RHO_SHIFT : int25_array := (
         0,  1, 62, 28, 27,
        36, 44,  6, 55, 20,
         3, 10, 43, 25, 39,
        41, 45, 15, 21,  8,
        18,  2, 61, 56, 14
    );

    -- Permutación Pi directa: pi_out(PI_DEST(i)) <= rho_out(i)
    constant PI_DEST : int25_array := (
         0, 10, 20,  5, 15,
        16,  1, 11, 21,  6,
         7, 17,  2, 12, 22,
        23,  8, 18,  3, 13,
        14, 24,  9, 19,  4
    );

    -- Constantes de ronda Iota (24 rondas)
    constant RC : rc_array_t := (
        x"0000000000000001", x"0000000000008082", x"800000000000808A", x"8000000080008000",
        x"000000000000808B", x"0000000080000001", x"8000000080008081", x"8000000000008009",
        x"000000000000008A", x"0000000000000088", x"0000000080008009", x"000000008000000A",
        x"000000008000808B", x"800000000000008B", x"8000000000008089", x"8000000000008003",
        x"8000000000008002", x"8000000000000080", x"000000000000800A", x"800000008000000A",
        x"8000000080008081", x"8000000000008080", x"0000000080000001", x"8000000080008008"
    );

    -- Función auxiliar de rotación circular a la izquierda (64 bits)
    function rotl64(val : std_logic_vector(63 downto 0); sh : integer) return std_logic_vector is
    begin
        if sh = 0 then
            return val;
        else
            return val(63 - sh downto 0) & val(63 downto 64 - sh);
        end if;
    end function;

    -- Máquina de estados y registros principales
    type fsm_state_t is (IDLE, COMPUTE, DONE_OUT);
    signal fsm_state : fsm_state_t := IDLE;
    signal round_cnt : integer range 0 to 23 := 0;
    signal state_reg : state_array_t := (others => (others => '0'));

    -- Señales combinacionales intermedias de una ronda
    signal column      : col_array_t;
    signal d           : col_array_t;
    signal state_theta : state_array_t;
    signal state_rho   : state_array_t;
    signal state_pi    : state_array_t;
    signal state_chi   : state_array_t;
    signal state_final : state_array_t;

begin

    -- =========================================================================
    -- LÓGICA COMBINACIONAL DE 1 RONDA COMPLETA (Theta -> Rho -> Pi -> Chi -> Iota)
    -- =========================================================================

    -- 1. THETA: paridad de columnas y difusión
    gen_theta_col: for x in 0 to 4 generate
        column(x) <= state_reg(x) xor state_reg(x + 5) xor state_reg(x + 10) xor
                     state_reg(x + 15) xor state_reg(x + 20);
    end generate;

    gen_theta_d: for x in 0 to 4 generate
        d(x) <= column((x + 4) mod 5) xor rotl64(column((x + 1) mod 5), 1);
    end generate;

    gen_theta_out: for y in 0 to 4 generate
        gen_theta_x: for x in 0 to 4 generate
            state_theta(5*y + x) <= state_reg(5*y + x) xor d(x);
        end generate;
    end generate;

    -- 2. RHO: rotaciones fijas por palabra
    gen_rho: for i in 0 to 24 generate
        state_rho(i) <= rotl64(state_theta(i), RHO_SHIFT(i));
    end generate;

    -- 3. PI: permutación de posiciones
    gen_pi: for i in 0 to 24 generate
        state_pi(PI_DEST(i)) <= state_rho(i);
    end generate;

    -- 4. CHI: sustitución no lineal por filas
    gen_chi_y: for y in 0 to 4 generate
        gen_chi_x: for x in 0 to 4 generate
            state_chi(5*y + x) <= state_pi(5*y + x) xor
                                  ((not state_pi(5*y + ((x + 1) mod 5))) and state_pi(5*y + ((x + 2) mod 5)));
        end generate;
    end generate;

    -- 5. IOTA: inyección de constante de ronda en la palabra (0,0)
    state_final(0) <= state_chi(0) xor RC(round_cnt);
    gen_iota_rest: for i in 1 to 24 generate
        state_final(i) <= state_chi(i);
    end generate;

    -- =========================================================================
    -- MAPEO DE SALIDA PARALELA (1600 bits) Y SEÑALES DE HANDSHAKE
    -- =========================================================================
    gen_out_pack: for i in 0 to 24 generate
        output((i + 1)*64 - 1 downto i*64) <= state_reg(i);
    end generate;

    input_ready  <= '1' when fsm_state = IDLE else '0';
    output_valid <= '1' when fsm_state = DONE_OUT else '0';

    -- =========================================================================
    -- MÁQUINA DE ESTADOS DE CONTROL (FSM)
    -- =========================================================================
    process(clk)
    begin
        if rising_edge(clk) then
            if rst = '1' then
                fsm_state <= IDLE;
                round_cnt <= 0;
                state_reg <= (others => (others => '0'));
            else
                case fsm_state is
                    when IDLE =>
                        if input_valid = '1' then
                            -- Captura de las 25 palabras en paralelo (1 ciclo)
                            for i in 0 to 24 loop
                                state_reg(i) <= input((i + 1)*64 - 1 downto i*64);
                            end loop;
                            round_cnt <= 0;
                            fsm_state <= COMPUTE;
                        end if;

                    when COMPUTE =>
                        state_reg <= state_final;
                        if round_cnt = 23 then
                            fsm_state <= DONE_OUT;
                        else
                            round_cnt <= round_cnt + 1;
                        end if;

                    when DONE_OUT =>
                        if output_ready = '1' then
                            fsm_state <= IDLE;
                        end if;
                end case;
            end if;
        end if;
    end process;

end Behavioral;